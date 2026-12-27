from uuid import UUID

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from accounts.household import set_finance_access
from accounts.models import Household, HouseholdMember, User


class Command(BaseCommand):
    help = "Create one household from explicitly selected existing Accounts UUIDs."

    def add_arguments(self, parser):
        parser.add_argument("--name", required=True)
        parser.add_argument("--owner", action="append", type=UUID, required=True)
        parser.add_argument("--member", action="append", type=UUID, default=[])
        parser.add_argument("--grant-finance", action="store_true",
                            help="Also grant Finance app access to all selected people.")

    @transaction.atomic
    def handle(self, **options):
        owners = options["owner"]
        selected = owners + options["member"]
        if len(set(selected)) != len(selected):
            raise CommandError("Select each person once.")
        home = Household(name=options["name"].strip())
        try:
            home.full_clean()
        except ValidationError as exc:
            raise CommandError("Provide a household name of 1 to 120 characters.") from exc

        # Lock in deterministic order so concurrent bootstrap attempts cannot
        # attach the same people to two different households.
        users = User.objects.select_for_update().filter(is_active=True, pk__in=selected)
        by_id = {user.pk: user for user in users.order_by("pk")}
        if len(by_id) != len(selected):
            raise CommandError("Every selected account must exist and be active.")
        if HouseholdMember.objects.filter(user_id__in=selected).exists():
            raise CommandError("A selected account already belongs to a household.")
        home.save()
        for user_id in selected:
            HouseholdMember.objects.create(
                household=home, user=by_id[user_id],
                role=HouseholdMember.OWNER if user_id in owners else HouseholdMember.MEMBER,
            )
        if options["grant_finance"]:
            try:
                for user_id in selected:
                    set_finance_access(by_id[owners[0]], user_id, True)
            except ValidationError as exc:
                raise CommandError(exc.messages[0]) from exc
        return f"Created household {home.pk} with {len(selected)} people. Purchase linking is off."
