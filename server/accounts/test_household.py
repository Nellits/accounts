from io import StringIO
from uuid import uuid4

from django.contrib.auth.models import AnonymousUser, Group
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.management import call_command, CommandError
from django.db import IntegrityError, transaction
from django.test import TestCase, override_settings

from .household import (
    can_link_purchases,
    membership_for,
    remove_member,
    set_finance_access,
    set_purchase_link,
    set_role,
)
from .models import Household, HouseholdMember, User


@override_settings(CLIENTS={"inventory": {}, "finance": {}})
class HouseholdTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.finance = Group.objects.create(name="finance")
        cls.inventory = Group.objects.create(name="inventory")
        cls.owner = User.objects.create_user("owner@example.test")
        cls.member = User.objects.create_user("member@example.test")
        cls.outsider = User.objects.create_user("outsider@example.test")

    def bootstrap(self, *args):
        return call_command(
            "bootstrap_household", "--name", "Example",
            "--owner", str(self.owner.pk), *args, stdout=StringIO()
        )

    def pair(self):
        self.bootstrap("--member", str(self.member.pk))

    def test_explicit_bootstrap_does_not_imply_app_grants(self):
        self.pair()
        self.assertEqual(membership_for(self.owner).role, "owner")
        self.assertEqual(membership_for(self.member).role, "member")
        self.assertFalse(membership_for(self.member).household.purchase_link_enabled)
        self.assertFalse(self.owner.groups.exists())
        self.assertFalse(self.member.groups.exists())
        self.assertIsNone(membership_for(self.outsider))
        self.assertIsNone(membership_for(AnonymousUser()))
        self.assertFalse(can_link_purchases(AnonymousUser()))
        with self.assertRaises(CommandError):
            self.bootstrap("--grant-finance")
        self.assertFalse(self.owner.groups.exists())
        self.assertEqual(Household.objects.count(), 1)

    def test_bootstrap_rejects_duplicates_unknowns_inactive_and_unconfigured_grants(self):
        User.objects.filter(pk=self.member.pk).update(is_active=False)
        for target in (self.owner.pk, uuid4(), self.member.pk):
            with self.assertRaises(CommandError):
                self.bootstrap("--member", str(target))
        with override_settings(CLIENTS={"inventory": {}}), self.assertRaises(CommandError):
            self.bootstrap("--grant-finance")
        self.assertFalse(Household.objects.exists())
        self.assertFalse(self.owner.groups.exists())

    def test_role_constraints_and_unique_membership(self):
        self.bootstrap()
        home = Household.objects.create(name="Other")
        with self.assertRaises(IntegrityError), transaction.atomic():
            HouseholdMember.objects.create(user=self.owner, household=home)
        with self.assertRaises(IntegrityError), transaction.atomic():
            HouseholdMember.objects.create(user=self.member, household=home, role="admin")

    def test_purchase_access_is_live_and_requires_both_groups(self):
        self.pair()
        self.member.groups.add(self.inventory)
        set_finance_access(self.owner, self.member.pk, True)
        self.assertFalse(can_link_purchases(self.member))
        set_purchase_link(self.owner, True)
        self.assertTrue(can_link_purchases(self.member))
        self.assertFalse(can_link_purchases(self.owner))
        self.member.groups.remove(self.inventory)
        self.assertFalse(can_link_purchases(self.member))
        self.member.groups.add(self.inventory)
        set_finance_access(self.owner, self.member.pk, False)
        self.assertFalse(can_link_purchases(self.member))
        set_finance_access(self.owner, self.member.pk, True)
        with override_settings(CLIENTS={"inventory": {}}):
            self.assertFalse(can_link_purchases(self.member))
        set_purchase_link(self.owner, False)
        self.assertFalse(can_link_purchases(self.member))
        set_purchase_link(self.owner, True)
        User.objects.filter(pk=self.member.pk).update(is_active=False)
        self.assertIsNone(membership_for(self.member))
        self.assertFalse(can_link_purchases(self.member))
        with self.assertRaises(ValidationError):
            set_finance_access(self.owner, self.member.pk, True)
        set_finance_access(self.owner, self.member.pk, False)

    def test_no_self_elevation_or_cross_household_writes(self):
        self.pair()
        self.outsider.groups.add(self.inventory, self.finance)
        HouseholdMember.objects.create(
            household=Household.objects.create(name="Other"),
            user=self.outsider, role="owner",
        )
        set_purchase_link(self.owner, True)
        self.assertFalse(can_link_purchases(self.outsider))
        for actor in [self.member, self.outsider, AnonymousUser()]:
            for action, arg in [(set_role, "owner"), (set_finance_access, True)]:
                with self.assertRaises(PermissionDenied):
                    action(actor, self.member.pk, arg)
            with self.assertRaises(PermissionDenied):
                remove_member(actor, self.owner.pk)
        with self.assertRaises(PermissionDenied):
            set_purchase_link(self.member, True)
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        with self.assertRaises(PermissionDenied):
            set_purchase_link(self.owner, False)

    def test_invalid_roles_and_non_boolean_switches_fail_closed(self):
        self.pair()
        with self.assertRaises(ValidationError):
            set_role(self.owner, self.member.pk, "admin")
        with self.assertRaises(ValidationError):
            set_finance_access(self.owner, self.member.pk, "false")
        with self.assertRaises(ValidationError):
            set_purchase_link(self.owner, "false")

    def test_last_active_owner_and_handoff(self):
        self.bootstrap("--owner", str(self.member.pk), "--grant-finance")
        self.assertTrue(self.member.groups.filter(name="finance").exists())
        User.objects.filter(pk=self.member.pk).update(is_active=False)
        with self.assertRaises(ValidationError):
            set_role(self.owner, self.owner.pk, "member")
        with self.assertRaises(ValidationError):
            remove_member(self.owner, self.owner.pk)
        User.objects.filter(pk=self.member.pk).update(is_active=True)
        set_role(self.owner, self.owner.pk, "member")
        with self.assertRaises(PermissionDenied):
            set_role(self.owner, self.owner.pk, "owner")
        set_role(self.member, self.owner.pk, "owner")
        self.owner.groups.add(self.inventory)
        remove_member(self.member, self.owner.pk)
        self.assertIsNone(membership_for(self.owner))
        self.assertFalse(self.owner.groups.filter(name="finance").exists())
        self.assertTrue(self.owner.groups.filter(name="inventory").exists())
