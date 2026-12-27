"""Read-only backchannel for trusted app servers, never browser credentials."""
import json
from secrets import compare_digest
from uuid import UUID

from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .household import can_link_purchases, membership_for
from .models import HouseholdMember, User


@csrf_exempt  # No session or cookie authentication. Each server has a distinct key.
@never_cache
@require_POST
def context(request):
    denied = JsonResponse({"error": "denied"}, status=403)
    app = request.headers.get("X-Nellits-App", "")
    key = settings.PERMISSIONS_KEYS.get(app)
    auth = request.headers.get("Authorization", "")
    if (not request.is_secure() or request.headers.get("Origin") or request.COOKIES
            or not key or app not in settings.CLIENTS or not auth.isascii()
            or not compare_digest(auth, "Bearer " + key)):
        return denied
    if request.content_type != "application/json":
        return denied
    try:
        data = json.loads(request.body)
        if not isinstance(data, dict) or set(data) != {"issuer", "subject"}:
            return denied
        if data["issuer"] != settings.OAUTH2_PROVIDER["OIDC_ISS_ENDPOINT"]:
            return denied
        subject = UUID(str(data["subject"]))
    except (ValueError, TypeError):
        return denied
    # The trusted caller supplies its verified OIDC subject, never a browser-provided ID.
    user = User.objects.filter(pk=subject, is_active=True, groups__name=app).first()
    member = membership_for(user)
    if not member:
        return denied
    partner = member.role == HouseholdMember.PARTNER
    permissions = ["purchases.link"] if can_link_purchases(user) else []
    if app == "finance" and partner:
        permissions.append("finance.shared")
    return JsonResponse({
        "householdId": str(member.household_id),
        "role": HouseholdMember.OWNER if partner else member.role,
        "permissions": permissions,
    })
