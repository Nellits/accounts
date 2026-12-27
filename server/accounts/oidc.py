from django.conf import settings
from oauth2_provider.oauth2_validators import OAuth2Validator

from .household import membership_for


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

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        if not super().validate_code(client_id, code, client, request, *args, **kwargs):
            return False
        if client_id not in settings.CLIENTS or (client_id == "finance" and not membership_for(request.user)):
            return False
        return request.user.is_active and request.user.groups.filter(name=client_id).exists()

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        # The web apps consume a single code and establish their own local sessions.
        return grant_type == "authorization_code" and super().validate_grant_type(
            client_id, grant_type, client, request, *args, **kwargs
        )

    def save_bearer_token(self, token, request, *args, **kwargs):
        token.pop("refresh_token", None)
        return super().save_bearer_token(token, request, *args, **kwargs)
