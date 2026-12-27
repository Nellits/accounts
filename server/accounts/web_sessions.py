"""Server-side links between an app's OIDC login and the Accounts browser session."""
import base64
import binascii
import json
import re
from datetime import timedelta
from secrets import compare_digest, token_urlsafe
from uuid import UUID

from django.conf import settings
from django.contrib.auth import BACKEND_SESSION_KEY, HASH_SESSION_KEY, SESSION_KEY
from django.contrib.auth.signals import user_logged_in
from django.dispatch import receiver
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .household import membership_for
from .models import AppSession, User


@receiver(user_logged_in)
def set_deadline(sender, request, **kwargs):
    # Absolute expiry. A later session write cannot extend the sign-in.
    request.session.set_expiry(timezone.now() + timedelta(seconds=settings.SESSION_COOKIE_AGE))


def bind_session(request, app):
    # Do not disclose the Accounts cookie to any app. The same browser
    # gets a different opaque reference per app. Session.flush() cascades.
    binding, _ = AppSession.objects.get_or_create(
        session_id=request.session.session_key, app=app,
        defaults={"sid": token_urlsafe(32)},
    )
    if request.session.get("_session_expiry") is None:
        # Keep the original deadline for sessions created before this rollout.
        request.session.set_expiry(binding.session.expire_date)
    return binding.sid


def deadline(app, sid, user):
    if not user or not user.is_active or not isinstance(sid, str):
        return None
    row = AppSession.objects.select_related("session").filter(
        app=app, sid=sid, session__expire_date__gt=timezone.now(),
    ).first()
    if not row:
        return None
    # Verify the signed Django session and the current password hash without
    # refreshing it or allowing an app to supply the central browser cookie.
    data = row.session.get_decoded()
    if (data.get(SESSION_KEY) != str(user.pk)
            or data.get(BACKEND_SESSION_KEY) not in settings.AUTHENTICATION_BACKENDS
            or not compare_digest(data.get(HASH_SESSION_KEY, ""), user.get_session_auth_hash())):
        return None
    return int(row.session.expire_date.timestamp())


def may_use(user, app):
    return (app in settings.CLIENTS and user.is_active
            and user.groups.filter(name=app).exists()
            and (app != "finance" or membership_for(user) is not None))


def authenticated_client(request):
    if not request.is_secure() or "Origin" in request.headers or request.COOKIES:
        return None
    scheme, _, value = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        client, sep, secret = base64.b64decode(value, validate=True).partition(b":")
        slug = client.decode("ascii")
    except (ValueError, binascii.Error):
        return None
    config = settings.CLIENTS.get(slug)
    if config and sep and compare_digest(secret, config["secret"].encode()):
        return slug
    return None


@csrf_exempt  # Backchannel only. Browser cookies cannot authenticate this route.
@never_cache
@require_POST
def check(request):
    app = authenticated_client(request)
    if not app:
        return JsonResponse({"error": "invalid_client"}, status=401)
    if request.content_type != "application/json":
        return JsonResponse({"error": "invalid_request"}, status=400)
    try:
        data = json.loads(request.body)
        if (not isinstance(data, dict) or set(data) != {"sid", "sub"}
                or not isinstance(data["sub"], str) or not isinstance(data["sid"], str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", data["sid"])):
            raise ValueError
        subject = UUID(data["sub"])
    except (ValueError, TypeError):
        return JsonResponse({"active": False})
    user = User.objects.filter(pk=subject).first()
    expires = deadline(app, data["sid"], user)
    if not expires:
        return JsonResponse({"active": False})
    if not may_use(user, app):
        return JsonResponse({"error": "denied"}, status=403)
    return JsonResponse({"active": True, "expires_at": expires})
