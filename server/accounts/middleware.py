from datetime import timedelta
from secrets import token_urlsafe

from django.conf import settings
from django.db import transaction
from django.http import HttpResponse
from django.utils import timezone
from django.utils.crypto import salted_hmac

from .models import Attempt


def over_limit(key, limit):
    now = timezone.now()
    digest = salted_hmac("accounts.attempt", key, algorithm="sha256").hexdigest()
    with transaction.atomic():
        attempt, created = Attempt.objects.select_for_update().get_or_create(
            key=digest, defaults={"expires": now + timedelta(minutes=10)}
        )
        if not created:
            if attempt.expires <= now:
                attempt.count = 0
                attempt.expires = now + timedelta(minutes=10)
            attempt.count += 1
            attempt.save(update_fields=["count", "expires"])
    return attempt.count > limit


class AccountsMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.app_origins = " ".join(app["origin"] for app in settings.CLIENTS.values())

    def process_view(self, request, view_func, view_args, view_kwargs):
        if request.method != "POST" or request.path not in {
            "/login/", "/register/", "/activate/", "/admin/login/", "/forgot-password/", "/change-password/",
        }:
            return None
        ip = request.headers.get("X-Real-IP") or request.META.get("REMOTE_ADDR", "")
        email = (request.POST.get("username") or request.POST.get("email") or "").strip().lower()
        if over_limit(f"ip:{ip}", 40) or (email and over_limit(f"{request.path}:{email}", 10)):
            return HttpResponse("Too many attempts. Try again in 10 minutes.", status=429,
                                headers={"Retry-After": "600"})
        return None

    def __call__(self, request):
        script_policy = ""
        if request.path == settings.LOGIN_URL:
            request.login_nonce = token_urlsafe(24)
            script_policy = f"script-src 'nonce-{request.login_nonce}'; "
        response = self.get_response(request)
        if not request.path.startswith("/admin/"):
            mcp_destination = getattr(request, "mcp_destination", "")
            response["Content-Security-Policy"] = (
                f"{script_policy}default-src 'none'; style-src 'self'; img-src 'self'; "
                f"frame-ancestors 'none'; base-uri 'none'; form-action 'self' {self.app_origins} {mcp_destination}"
            )
        if response.get("Content-Type", "").startswith("text/html"):
            response["Cache-Control"] = "no-store"
        return response
