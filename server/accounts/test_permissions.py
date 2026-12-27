import json
from uuid import uuid4

from django.conf import settings
from django.contrib.auth.models import Group
from django.core.management import call_command
from django.test import TestCase

from .forms import RegisterForm
from .household import set_finance_access, set_purchase_link
from .models import Household, HouseholdMember, User


class PermissionsTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("sync_clients")
        cls.owner = User.objects.create_user("owner@example.test")
        cls.owner.groups.set(Group.objects.all())
        cls.home = Household.objects.create(name="Example")
        HouseholdMember.objects.create(user=cls.owner, household=cls.home, role="owner")

    def lookup(self, app="finance", payload=None, **headers):
        return self.client.post("/api/household/context", data=json.dumps(payload or {
            "issuer": settings.OAUTH2_PROVIDER["OIDC_ISS_ENDPOINT"], "subject": str(self.owner.pk)
        }), secure=True, content_type="application/json", headers={
            "X-Nellits-App": app,
            "Authorization": "Bearer " + settings.PERMISSIONS_KEYS[app],
            **headers,
        })

    def test_signup_grants_only_original_apps(self):
        password = str(uuid4())
        form = RegisterForm(data={"email": "new@example.test", "password1": password, "password2": password})
        self.assertTrue(form.is_valid(), form.errors)
        user = form.save()
        self.assertSetEqual(set(user.groups.values_list("name", flat=True)),
                            {"inventory", "packages", "todos", "blueprint"})
        self.assertFalse(HouseholdMember.objects.filter(user=user).exists())

    def test_both_apps_recheck_membership_and_permissions(self):
        self.assertEqual(self.lookup().json()["permissions"], [])
        set_purchase_link(self.owner, True)
        for app in ("inventory", "finance"):
            r = self.lookup(app)
            self.assertIn("no-store", r.headers["Cache-Control"])
            self.assertEqual(r.json(), {"householdId": str(self.home.pk), "role": "owner",
                                        "permissions": ["purchases.link"]})
        set_finance_access(self.owner, self.owner.pk, False)
        self.assertEqual(self.lookup().status_code, 403)
        self.assertEqual(self.lookup("inventory").json()["permissions"], [])
        self.owner.is_active = False
        self.owner.save()
        self.assertEqual(self.lookup("inventory").status_code, 403)

    def test_reject_wrong_service_browser_and_untrusted_claims(self):
        for extra in [{"Authorization": "Bearer " + settings.PERMISSIONS_KEYS["inventory"]},
                      {"Authorization": ""}, {"Origin": "https://finance.example.test"}]:
            self.assertEqual(self.lookup(**extra).status_code, 403)
        for payload in [{"issuer": "wrong", "subject": str(self.owner.pk)},
                        {"subject": "bad"}, {"role": "owner"}, ["invalid"]]:
            self.assertEqual(self.lookup(payload=payload).status_code, 403)
        self.client.force_login(self.owner)
        self.assertEqual(self.lookup().status_code, 403)

    def test_orphan_group_does_not_advertise_finance(self):
        from types import SimpleNamespace
        from .oidc import app_groups

        request = SimpleNamespace(user=self.owner)
        self.assertIn("finance", app_groups(request))
        HouseholdMember.objects.filter(user=self.owner).delete()
        self.assertNotIn("finance", app_groups(request))
        self.assertEqual(self.lookup().status_code, 403)

class PartnerAccessTests(PermissionsTests):
    def test_partner_grants_are_household_specific(self):
        from .household import set_role
        from django.core.exceptions import PermissionDenied, ValidationError
        with self.assertRaises(PermissionDenied):
            set_role(self.owner, self.owner.pk, "partner")
        HouseholdMember.objects.filter(user=self.owner).update(role="partner")
        self.assertEqual(self.lookup().json()["permissions"], ["finance.shared"])
        self.assertEqual(self.lookup("inventory").json()["permissions"], [])
        with self.assertRaises(ValidationError):
            set_role(self.owner, self.owner.pk, "member")
        self.client.force_login(self.owner)
        self.assertContains(self.client.get("/", secure=True), "Finance")
        self.assertContains(self.client.get("/household/", secure=True), "Partner")

    def test_partner_can_promote_a_household_member(self):
        HouseholdMember.objects.filter(user=self.owner).update(role="partner")
        other = User.objects.create_user("other@example.test")
        membership = HouseholdMember.objects.create(user=other, household=self.home)
        self.client.force_login(self.owner)
        response = self.client.post("/household/", {"action": "role", "value": "partner",
            "household_id": str(self.home.pk), "user_id": str(other.pk)}, secure=True)
        self.assertEqual(response.status_code, 302)
        membership.refresh_from_db()
        self.assertEqual(membership.role, "partner")

    def test_linking_needs_both_services_and_can_be_revoked(self):
        HouseholdMember.objects.filter(user=self.owner).update(role="partner")
        set_purchase_link(self.owner, True)
        with self.settings(PERMISSIONS_KEYS={"finance": settings.PERMISSIONS_KEYS["finance"]}):
            self.assertEqual(self.lookup().json()["permissions"], ["finance.shared"])
        self.assertEqual(self.lookup().json()["permissions"], ["purchases.link", "finance.shared"])
        self.assertEqual(self.lookup("inventory").json()["permissions"], ["purchases.link"])
        set_purchase_link(self.owner, False)
        self.assertEqual(self.lookup().json()["permissions"], ["finance.shared"])
        self.assertEqual(self.lookup("inventory").json()["permissions"], [])
