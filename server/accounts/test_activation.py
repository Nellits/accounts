from datetime import timedelta
from secrets import token_urlsafe

from django.contrib.auth.models import Group
from django.test import TestCase
from django.utils import timezone

from .activation import reserved_email
from .models import Household, HouseholdMember, User


class ActivationTests(TestCase):
    def setUp(self):
        self.code = token_urlsafe(32)
        self.owner = User.objects.create_user(reserved_email(self.code), is_active=False)
        self.member = HouseholdMember.objects.create(
            household=Household.objects.create(name="Home"), user=self.owner, role="owner")
        Group.objects.create(name="finance")
        self.data = dict(code=self.code, email="new@example.com",
                         password1="a-strong-password", password2="a-strong-password")

    def test_once_preserves_user(self):
        r = self.client.post("/activate/", self.data, secure=True)
        self.assertEqual(r.status_code, 302)
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.is_active)
        self.assertTrue(self.owner.check_password(self.data["password1"]))
        self.assertTrue(self.owner.groups.filter(name="finance").exists())
        self.client.logout()
        self.assertContains(self.client.post("/activate/", dict(self.data, email="other@example.com"),
                                            secure=True), "invalid or expired")
        self.assertEqual(User.objects.count(), 1)

    def test_rejected(self):
        for fields in [dict(code="bad"), dict(password1="bad", password2="bad"),
                       dict(email="invalid"),dict(email="x@enrollment.invalid")]:
            r = self.client.post("/activate/", dict(self.data, **fields), secure=True)
            self.assertEqual(r.status_code, 200)
            self.assertNotContains(r,self.code)
        self.owner.date_joined = timezone.now() - timedelta(days=2)
        self.owner.save()
        self.assertContains(self.client.post("/activate/", self.data, secure=True), "invalid or expired")
        self.owner.refresh_from_db()
        self.assertFalse(self.owner.is_active)
        self.assertFalse(self.owner.groups.exists())

    def test_partner_invitation_is_bound_to_email_and_single_use(self):
        self.owner.email = reserved_email(self.code, self.data["email"])
        self.owner.save()
        self.member.role = "partner"
        self.member.save()
        bad = dict(self.data, email="wrong@example.test")
        self.assertContains(self.client.post("/activate/", bad, secure=True), "invalid or expired")
        self.test_once_preserves_user()
