from datetime import timedelta

from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import connection
from django.utils import timezone

from accounts.models import Attempt, ConnectorClient, ConnectorCredential, ConnectorGrant


class Command(BaseCommand):
    help = "Prepare the isolated Accounts schema and app clients on deployment."

    def handle(self, **options):
        with connection.cursor() as cursor:
            cursor.execute("CREATE SCHEMA IF NOT EXISTS nellits_accounts")
        call_command("migrate", interactive=False, verbosity=0)
        call_command("sync_clients")
        call_command("clearsessions")
        call_command("cleartokens", verbosity=0)
        now = timezone.now()
        Attempt.objects.filter(expires__lte=now).delete()
        ConnectorCredential.objects.filter(kind="access", expires__lte=now).delete()
        ConnectorGrant.objects.filter(expires__lte=now).delete()
        ConnectorClient.objects.filter(connectorgrant=None, created_at__lt=now - timedelta(days=90)).delete()
