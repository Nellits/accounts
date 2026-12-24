from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import connection
from django.utils import timezone

from accounts.models import Attempt


class Command(BaseCommand):
    help = "Prepare the isolated Accounts schema and app clients on deployment."

    def handle(self, **options):
        with connection.cursor() as cursor:
            cursor.execute("CREATE SCHEMA IF NOT EXISTS nellits_accounts")
        call_command("migrate", interactive=False, verbosity=0)
        call_command("sync_clients")
        call_command("clearsessions")
        call_command("cleartokens", verbosity=0)
        Attempt.objects.filter(expires__lte=timezone.now()).delete()
