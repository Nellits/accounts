from django.conf import settings
from oauth2_provider.oauth2_validators import OAuth2Validator

from .household import membership_for
from .web_sessions import deadline, may_use


def app_groups(request):
    groups = request.user.groups.filter(name__in=settings.CLIENTS.keys())
    if "finance" in settings.CLIENTS and not membership_for(request.user):
        groups = groups.exclude(name="finance")
    return list(groups.order_by("name").values_list("name", flat=True))


class AccountsValidator(OAuth2Validator):
    oidc_claim_scope = {**OAuth2Validator.oidc_claim_scope, "nellits_apps": "openid"}

    def get_additional_claims(self):
        return {
            "email": lambda r: r.user.email,
            "name": lambda r: r.user.get_full_name() or r.user.email,
            "nellits_apps": app_groups,
        }

    def save_authorization_code(self, client_id, code, request, *args, **kwargs):
        # Persist only server-selected session metadata, never a sid supplied
        # by the OAuth client in the optional claims parameter.
        request.claims = {"accounts_sid": request.accounts_sid}
        return super().save_authorization_code(client_id, code, request, *args, **kwargs)

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        if not super().validate_code(client_id, code, client, request, *args, **kwargs):
            return False
        if not may_use(request.user, client_id):
            return False
        sid = request.claims.get("accounts_sid") if isinstance(request.claims, dict) else None
        expires = deadline(client_id, sid, request.user)
        if not expires:
            return False
        request.accounts_session = (sid, expires)
        return True

    def get_id_token_dictionary(self, token, token_handler, request):
        claims, expiration = super().get_id_token_dictionary(token, token_handler, request)
        claims["sid"], claims["nellits_session_exp"] = request.accounts_session
        return claims, expiration

    def get_discovery_claims(self, request):
        return [*super().get_discovery_claims(request), "sid", "nellits_session_exp"]

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        # The web apps consume a single code and establish their own local sessions.
        return grant_type == "authorization_code" and super().validate_grant_type(
            client_id, grant_type, client, request, *args, **kwargs
        )

    def save_bearer_token(self, token, request, *args, **kwargs):
        token.pop("refresh_token", None)
        return super().save_bearer_token(token, request, *args, **kwargs)
