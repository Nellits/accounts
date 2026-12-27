from django.conf import settings
from django.contrib.auth.models import Group
from django.test import Client, TestCase
from django.urls import reverse

from .household import can_link_purchases
from .models import Household, HouseholdMember, User
from .views import AUTHORIZE_PATH


class HouseholdControlsTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.home = Household.objects.create(name="Demo home")
        cls.owner = User.objects.create_user("owner@example.test", "local-test-password")
        cls.partner = User.objects.create_user("member@example.test")
        cls.outsider = User.objects.create_user("other@example.test")
        cls.membership = HouseholdMember.objects.create(
            user=cls.owner, household=cls.home, role=HouseholdMember.OWNER
        )
        HouseholdMember.objects.create(user=cls.partner, household=cls.home)
        Group.objects.get_or_create(name="finance")
        inventory, _ = Group.objects.get_or_create(name="inventory")
        cls.partner.groups.add(inventory)

    def setUp(self):
        self.url = reverse("household")
        self.client.force_login(self.owner)

    def post(self, action, value, user=None, household=None):
        return self.client.post(self.url, {
            "action": action, "value": value,
            "household_id": (household or self.home).pk,
            "user_id": (user or self.partner).pk,
        }, secure=True)

    def test_signed_in_home_and_login_destination(self):
        self.assertContains(self.client.get("/", secure=True), "Household settings")
        self.client.logout()
        self.assertRedirects(
            self.client.get(self.url, secure=True), "/login/?next=/household/",
            fetch_redirect_response=False,
        )
        login = self.client.post("/login/", {
            "next": self.url, "username": self.owner.email, "password": "local-test-password",
        }, secure=True)
        self.assertRedirects(login, self.url, fetch_redirect_response=False)
        response = self.client.get(self.url, secure=True)
        self.assertContains(response, "Demo home")
        self.assertContains(response, "Make owner")
        self.assertContains(response, "Enable Finance")
        self.assertNotContains(response, self.outsider.email)
        self.assertEqual(response["Cache-Control"], "no-store")

    def test_unauthorized_account_cannot_join_or_read_household(self):
        self.client.force_login(self.outsider)
        self.assertNotContains(self.client.get("/", secure=True), "Household settings")
        self.assertEqual(self.client.get(self.url, secure=True).status_code, 403)
        self.assertEqual(self.post("role", "owner", self.outsider).status_code, 403)

    def test_members_read_only(self):
        self.client.force_login(self.partner)
        page = self.client.get(self.url, secure=True)
        self.assertContains(page, "Inventory purchase linking")
        self.assertNotContains(page, "<form")
        for action, value in [("role", "owner"), ("purchase_link", "on"), ("finance", "on")]:
            with self.subTest(action=action):
                self.assertEqual(self.post(action, value).status_code, 403)

    def test_owner_changes_apply_to_current_household_only(self):
        other = Household.objects.create(name="Other home")
        HouseholdMember.objects.create(user=self.outsider, household=other, role="owner")
        self.assertEqual(self.post("finance", "on", self.outsider).status_code, 403)
        self.assertEqual(self.post("purchase_link", "on", household=other).status_code, 403)
        self.assertEqual(self.post("role", "admin").status_code, 400)
        self.assertEqual(self.post("purchase_link", "yes").status_code, 400)
        self.assertEqual(self.post("role", "member", self.owner).status_code, 302)
        self.assertContains(self.client.get(self.url, secure=True), 'role="alert"')
        self.membership.refresh_from_db()
        self.assertEqual(self.membership.role, "owner")
        self.assertEqual(self.post("role", "owner").status_code, 302)
        self.assertEqual(self.post("role", "member", self.owner).status_code, 302)
        self.assertEqual(self.post("finance", "on").status_code, 403)

    def test_feature_needs_two_apps_and_approval(self):
        self.assertFalse(can_link_purchases(self.partner))
        self.assertEqual(self.post("purchase_link", "on").status_code, 302)
        self.assertFalse(can_link_purchases(self.partner))
        self.assertEqual(self.post("finance", "on").status_code, 302)
        self.assertTrue(can_link_purchases(self.partner))
        self.assertEqual(self.post("finance", "off").status_code, 302)
        self.assertFalse(can_link_purchases(self.partner))
        self.assertEqual(self.post("purchase_link", "off").status_code, 302)
        self.home.refresh_from_db()
        self.assertFalse(self.home.purchase_link_enabled)

    def test_forged_change_rejected(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.owner)
        data = {"household_id": self.home.id, "action": "purchase_link", "value": "on"}
        self.assertEqual(client.post(self.url, data, secure=True, HTTP_ORIGIN="https://testserver").status_code, 403)
        client.get(self.url, secure=True)
        data["csrfmiddlewaretoken"] = client.cookies["__Host-nellits-csrf"].value
        self.assertEqual(client.post(self.url, data, secure=True, HTTP_ORIGIN="https://testserver").status_code, 302)

    def test_finance_group_alone_cannot_open_finance(self):
        finance = settings.CLIENTS["finance"]["origin"]
        self.outsider.groups.add(Group.objects.get(name="finance"))
        self.client.force_login(self.outsider)
        self.assertNotContains(self.client.get("/", secure=True), finance)
        authorization = self.client.get(AUTHORIZE_PATH, {
            "client_id": "finance", "redirect_uri": finance + "/api/session/callback",
            "response_type": "code", "scope": "openid",
            "code_challenge_method": "S256", "code_challenge": "x" * 43,
        }, secure=True)
        self.assertEqual(authorization.status_code, 403)
        self.client.force_login(self.owner)
        self.assertNotContains(self.client.get("/", secure=True), finance)
        self.post("finance", "on", self.owner)
        self.assertContains(self.client.get("/", secure=True), finance)
