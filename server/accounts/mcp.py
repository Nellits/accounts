"""Single-resource OAuth for public MCP clients. No first-party OIDC credentials."""
import base64
import hashlib
import json
import re
from datetime import timedelta
from secrets import compare_digest, token_urlsafe
from urllib.parse import urlencode, urlsplit
from uuid import UUID

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_GET, require_POST, require_http_methods

from .household import MANAGERS, membership_for
from .middleware import over_limit
from .models import ConnectorClient, ConnectorCredential, ConnectorGrant, HouseholdMember

RESOURCE = "https://mcp.nellits.com/mcp"
CODE_TTL = 90
ACCESS_TTL = 3600
REFRESH_TTL = 30 * 86400
DOMAINS = {
    "finance": ("Finance", "View accounts and transactions", "Match accounts and reconcile history"),
    "perky": ("Perky", "View cards, activity and benefits", "Manage cards, perks and decisions"),
    "inventory": ("Inventory", "View household items", "Manage household items"),
}
CALLBACKS = {
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chat.openai.com/connector_platform_oauth_redirect",
    "https://claude.ai/api/mcp/auth_callback",
}


def allowed_callback(uri):
    if not isinstance(uri, str) or len(uri) > 512:
        return False
    if uri in CALLBACKS or re.fullmatch(r"https://chatgpt\.com/connector/oauth/[a-zA-Z0-9_-]+", uri):
        return True
    match = re.fullmatch(
        r"http://(?:127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})/[a-zA-Z0-9_/-]*", uri
    )
    return bool(match and int(match[1]) <= 65535)


def registered(client, uri):
    if not allowed_callback(uri):
        return False
    if uri in client.redirects:
        return True
    # Native clients may start a new loopback listener on each invocation.
    dest = urlsplit(uri)
    return dest.scheme == "http" and any(
        urlsplit(old).hostname == dest.hostname and urlsplit(old).path == dest.path
        for old in client.redirects
    )


def invalid(error="invalid_request", status=400):
    return JsonResponse({"error": error}, status=status)


def read_json(request):
    if request.content_type == "application/json":
        try:
            value = json.loads(request.body)
            if isinstance(value, dict):
                return value
        except (ValueError, RecursionError):
            pass
    return {}


@require_GET
def metadata(request):
    origin = settings.ACCOUNTS_ORIGIN
    return JsonResponse({
        "issuer": origin,
        "authorization_endpoint": origin + "/mcp/authorize",
        "token_endpoint": origin + "/mcp/token",
        "registration_endpoint": origin + "/mcp/register",
        "revocation_endpoint": origin + "/mcp/revoke",
        "scopes_supported": ["nellits"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
    })


@csrf_exempt
@never_cache
@require_POST
def register(request):
    if not settings.MCP_SERVICE_KEY:
        return invalid("temporarily_unavailable", 503)
    ip = request.headers.get("X-Real-IP") or request.META.get("REMOTE_ADDR", "")
    if over_limit("mcp.register:" + ip, 60) or over_limit("mcp.register", 300):
        return invalid("temporarily_unavailable", 429)
    data = read_json(request)
    uris = data.get("redirect_uris")
    name = data.get("client_name", "MCP client")
    if not isinstance(uris, list) or not 1 <= len(uris) <= 8 or not all(map(allowed_callback, uris)):
        return invalid("invalid_redirect_uri")
    if (data.get("token_endpoint_auth_method", "none") != "none"
            or data.get("scope", "nellits") != "nellits"
            or not isinstance(name, str) or not name.strip() or not name.isprintable() or len(name) > 80):
        return invalid("invalid_client_metadata")
    client = ConnectorClient.objects.create(name=name.strip(), redirects=uris)
    return JsonResponse({
        "client_id": str(client.pk), "client_name": client.name,
        "client_id_issued_at": int(client.created_at.timestamp()), "redirect_uris": uris,
        "scope": "nellits", "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
    }, status=201)


def domains(member):
    if not member or member.role not in MANAGERS or not member.user.is_active:
        return []
    apps = set(member.user.groups.values_list("name", flat=True)) & settings.CLIENTS.keys()
    result = []
    if member.role == HouseholdMember.PARTNER and "finance" in apps:
        result.extend(["finance", "perky"])
    if "inventory" in apps:
        result.append("inventory")
    return result


def effective(grant):
    if (grant.revoked or grant.expires <= timezone.now() or grant.member.user_id != grant.subject
            or grant.member.household_id != grant.household):
        return []
    return [permission for domain in domains(grant.member)
            for permission in (domain + ".read", domain + ".write") if permission in grant.permissions]


def choices(available, permissions):
    for domain in available:
        label, view, edit = DOMAINS[domain]
        selected = "write" if domain + ".write" in permissions else (
            "read" if domain + ".read" in permissions else "off")
        yield dict(key=domain, label=label, view=view, edit=edit, selected=selected)


def selected(post, available):
    level_all = post.get("level", "custom")
    if len(post.getlist("level")) > 1 or level_all not in {"custom", "read", "write"}:
        return []
    # Apply presets only to the app controls shown when the form was rendered.
    if level_all != "custom" and set(available) != set(DOMAINS).intersection(post):
        return []
    result = []
    for domain in DOMAINS:
        level = post.get(domain, "off")
        if len(post.getlist(domain)) > 1 or level not in {"off", "read", "write"}:
            return []
        if level_all != "custom" and domain in available:
            level = level_all
        if level != "off":
            if domain not in available:
                return []
            result.append(domain + ".read")
            if level == "write":
                result.append(domain + ".write")
    return result


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def issue(grant, kind, seconds):
    raw = token_urlsafe(32)
    ConnectorCredential.objects.create(
        digest=digest(raw), grant=grant, kind=kind, expires=timezone.now() + timedelta(seconds=seconds),
    )
    return raw


def single(params):
    return all(len(values) == 1 for _, values in params.lists())


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def authorize(request):
    member = membership_for(request.user)
    available = domains(member)
    if not settings.MCP_SERVICE_KEY or not available:
        return render(request, "notice.html", {
            "heading": "Access unavailable", "message": "Your account has no available connector permissions.",
        }, status=403)
    if request.method == "GET":
        p = request.GET
        if (not single(p) or p.get("response_type") != "code"
                or p.get("resource", RESOURCE) != RESOURCE or p.get("scope", "nellits") != "nellits"
                or p.get("code_challenge_method") != "S256"
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", p.get("code_challenge", ""))
                or len(p.get("state", "")) > 4096):
            return invalid()
        try:
            client = ConnectorClient.objects.get(pk=UUID(p.get("client_id", "")))
        except (ValueError, ConnectorClient.DoesNotExist):
            return invalid("invalid_client")
        uri = p.get("redirect_uri")
        if not registered(client, uri):
            return invalid("invalid_redirect_uri")
        ticket = token_urlsafe(24)
        # Bind all protocol fields to this login. Never accept callback data from the form.
        request.session["mcp_consent"] = {
            "member": member.pk, "home": str(member.household_id), "client": str(client.pk),
            "uri": uri, "challenge": p["code_challenge"], "state": p.get("state"),
            "ticket": ticket, "until": timezone.now().timestamp() + 300,
        }
        target = urlsplit(uri)
        request.mcp_destination = target.scheme + "://" + target.netloc
        return render(request, "connector.html", {
            "heading": "Connect to Nellits", "client": client, "uri": uri,
            "household": member.household, "ticket": ticket, "choices": list(choices(available, [])),
        })
    grant_data = request.session.pop("mcp_consent", None)
    if (not grant_data or grant_data["ticket"] != request.POST.get("ticket")
            or grant_data["member"] != member.pk or grant_data["home"] != str(member.household_id)
            or grant_data["until"] <= timezone.now().timestamp()):
        return invalid()
    query = {}
    if grant_data["state"] is not None:
        query["state"] = grant_data["state"]
    if request.POST.get("action") == "allow":
        permissions = selected(request.POST, available)
        if not permissions:
            request.session["mcp_consent"] = grant_data
            target = urlsplit(grant_data["uri"])
            request.mcp_destination = target.scheme + "://" + target.netloc
            return render(request, "connector.html", {
                "heading": "Connect to Nellits", "client": ConnectorClient.objects.get(pk=grant_data["client"]),
                "uri": grant_data["uri"], "ticket": grant_data["ticket"], "household": member.household,
                "choices": list(choices(available, [])), "error": "Choose at least one permission.",
            }, status=400)
        with transaction.atomic():
            grant = ConnectorGrant.objects.create(
                member=member, subject=member.user_id, household=member.household_id,
                client_id=grant_data["client"], redirect=grant_data["uri"],
                challenge=grant_data["challenge"], permissions=permissions,
                expires=timezone.now() + timedelta(seconds=CODE_TTL),
            )
            query["code"] = issue(grant, "code", CODE_TTL)
    else:
        query["error"] = "access_denied"
    response = redirect(grant_data["uri"] + "?" + urlencode(query))
    response.status_code = 303
    return response


def public_form(request):
    return (request.content_type == "application/x-www-form-urlencoded"
            and not request.headers.get("Authorization") and not request.POST.get("client_secret")
            and single(request.POST) and settings.MCP_SERVICE_KEY)


@csrf_exempt
@sensitive_post_parameters()
@never_cache
@require_POST
@transaction.atomic
def token(request):
    if not public_form(request):
        return invalid()
    p = request.POST
    if p.get("resource", RESOURCE) != RESOURCE:
        return invalid("invalid_target")
    if p.get("scope", "nellits") != "nellits":
        return invalid("invalid_scope")
    kind = {"authorization_code": "code", "refresh_token": "refresh"}.get(p.get("grant_type"))
    if not kind:
        return invalid("unsupported_grant_type")
    raw = p.get("code" if kind == "code" else "refresh_token", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", raw):
        return invalid("invalid_grant")
    # Lock the whole grant before inspecting consumption so concurrent exchanges
    # serialize with permission edits and revocations on PostgreSQL.
    grant = ConnectorGrant.objects.select_for_update().filter(
        connectorcredential__digest=digest(raw), connectorcredential__kind=kind,
    ).first()
    if not grant or str(grant.client_id) != p.get("client_id") or not effective(grant):
        return invalid("invalid_grant")
    credential = ConnectorCredential.objects.get(pk=digest(raw))
    if kind == "code":
        verifier = p.get("code_verifier", "")
        if (p.get("redirect_uri") != grant.redirect
                or not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier)):
            return invalid("invalid_grant")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        if not compare_digest(grant.challenge, challenge):
            return invalid("invalid_grant")
    if credential.consumed:
        grant.revoked = timezone.now()
        grant.save(update_fields=["revoked"])
        return invalid("invalid_grant")
    if credential.expires <= timezone.now():
        return invalid("invalid_grant")
    credential.consumed = True
    credential.save(update_fields=["consumed"])
    grant.expires = timezone.now() + timedelta(seconds=REFRESH_TTL)
    grant.save(update_fields=["expires"])
    return JsonResponse({
        "access_token": issue(grant, "access", ACCESS_TTL), "token_type": "Bearer",
        "refresh_token": issue(grant, "refresh", REFRESH_TTL), "expires_in": ACCESS_TTL, "scope": "nellits",
    })


@csrf_exempt
@sensitive_post_parameters()
@never_cache
@require_POST
def revoke(request):
    if not public_form(request) or not request.POST.get("token"):
        return invalid()
    try:
        client_id = UUID(request.POST.get("client_id", ""))
    except ValueError:
        return invalid("invalid_client")
    ConnectorGrant.objects.filter(
        client_id=client_id, connectorcredential__digest=digest(request.POST["token"]),
        connectorcredential__kind__in=["access", "refresh"],
    ).update(revoked=timezone.now())
    return HttpResponse()


@csrf_exempt
@never_cache
@require_POST
def introspect(request):
    auth = request.headers.get("Authorization", "")
    if (not request.is_secure() or request.COOKIES or request.headers.get("Origin")
            or not settings.MCP_SERVICE_KEY or not auth.isascii()
            or not compare_digest(auth, "Bearer " + settings.MCP_SERVICE_KEY)):
        return invalid("denied", 403)
    body = read_json(request)
    if set(body) != {"token"} or not isinstance(body.get("token"), str) or not body["token"].isascii():
        return invalid()
    token = ConnectorCredential.objects.select_related("grant__member__user").filter(
        pk=digest(body["token"]), kind="access", expires__gt=timezone.now(),
    ).first()
    permissions = effective(token.grant) if token else []
    if not permissions:
        return JsonResponse({"active": False})
    grant = token.grant
    return JsonResponse({
        "active": True, "subject": str(grant.subject), "householdId": str(grant.household),
        "permissions": permissions, "grantId": str(grant.pk), "clientId": str(grant.client_id),
        "scope": "nellits", "exp": int(token.expires.timestamp()), "aud": RESOURCE,
    })


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def connections(request):
    member = membership_for(request.user)
    available = domains(member)
    grants = ConnectorGrant.objects.filter(
        member=member, subject=request.user.pk, revoked=None, expires__gt=timezone.now(),
    )
    if request.method == "POST":
        try:
            grant_id = UUID(request.POST.get("grant", ""))
        except ValueError:
            return invalid()
        with transaction.atomic():
            grant = grants.select_for_update().filter(pk=grant_id).first()
            if not grant:
                return invalid("denied", 403)
            if request.POST.get("action") == "revoke":
                grant.revoked = timezone.now()
                grant.save(update_fields=["revoked"])
                messages.success(request, "Connection revoked.")
            elif request.POST.get("action") == "update":
                permissions = selected(request.POST, available)
                if str(grant.version) != request.POST.get("version"):
                    messages.error(request, "Permissions changed. Review the current settings and try again.")
                elif not permissions:
                    messages.error(request, "Choose at least one permission or revoke the connection.")
                else:
                    grant.permissions = permissions
                    grant.version += 1
                    grant.save(update_fields=["permissions", "version"])
                    messages.success(request, "Permissions saved.")
            else:
                return invalid()
        return redirect("connections")
    entries = []
    for grant in grants.select_related("client").order_by("-created_at"):
        fields = list(choices(available, grant.permissions))
        levels = {field["selected"] for field in fields}
        preset = next(iter(levels)) if levels in ({"read"}, {"write"}) else None
        entries.append({"grant": grant, "choices": fields, "preset": preset})
    return render(request, "connections.html", {
        "heading": "Connected apps & AI access", "entries": entries, "resource": RESOURCE,
    })
