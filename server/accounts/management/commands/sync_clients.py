from django.conf import settings
from django.contrib.auth.hashers import check_password
from django.contrib.auth.models import Group
from django.core.management.base import BaseCommand
from django.db import transaction
from oauth2_provider.models import Application


class Command(BaseCommand):
    help = "Reconcile the first-party OIDC clients and app access groups."

    @transaction.atomic
    def handle(self, **options):
        for slug, config in settings.CLIENTS.items():
            Group.objects.get_or_create(name=slug)
            client = Application.objects.filter(client_id=slug).first()
            if client is None:
                client = Application(client_id=slug, client_secret=config["secret"])
            elif not check_password(config["secret"], client.client_secret):
                client.client_secret = config["secret"]
            client.name = config["name"]
            client.client_type = Application.CLIENT_CONFIDENTIAL
            client.authorization_grant_type = Application.GRANT_AUTHORIZATION_CODE
            client.algorithm = Application.RS256_ALGORITHM
            client.skip_authorization = True
            client.redirect_uris = config["origin"] + "/api/session/callback"
            client.post_logout_redirect_uris = config["origin"] + "/"
            client.full_clean()
            client.save()
            # Check that the configured signing key can be loaded before going live.
            client.jwk_key.thumbprint()
