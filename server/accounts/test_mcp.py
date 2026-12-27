import base64
import hashlib
from secrets import token_urlsafe
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

from django.conf import settings
from django.contrib.auth.models import Group
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from .mcp import RESOURCE
from .models import ConnectorCredential, ConnectorGrant, Household, HouseholdMember, User

CALLBACK = "http://127.0.0.1:8765/callback"


@override_settings(MCP_SERVICE_KEY=token_urlsafe(32))
class ConnectorTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("partner@example.test", "test-password")
        self.member = HouseholdMember.objects.create(
            user=self.user, role="partner", household=Household.objects.create(name="Home"))
        self.user.groups.add(Group.objects.create(name="finance"), Group.objects.create(name="inventory"))
        self.client.force_login(self.user)
        self.app = Client()
        self.service = Client()
        self.client_id = self.register(CALLBACK).json()["client_id"]
        self.verifier = token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).decode()[:-1]
        self.params = dict(client_id=self.client_id, redirect_uri=CALLBACK, state="state + & ⓐ",
                           response_type="code", code_challenge_method="S256",
                           code_challenge=challenge, resource=RESOURCE, scope="nellits")

    def register(self, uri):
        return self.app.post("/mcp/register", {"redirect_uris": [uri], "client_name": "Test client"},
                             content_type="application/json", secure=True)

    def form(self, path, **kwargs):
        return self.app.post("/mcp/" + path, urlencode(dict({"client_id": self.client_id}, **kwargs)),
                             content_type="application/x-www-form-urlencoded", secure=True)

    def grant(self, **permissions):
        page = self.client.get("/mcp/authorize", self.params, secure=True)
        self.assertContains(page, "Test client")
        self.assertIn("http://127.0.0.1:8765", page["Content-Security-Policy"])
        data = dict(ticket=page.context["ticket"], action="allow", **permissions)
        result = self.client.post("/mcp/authorize", data, secure=True)
        self.assertEqual(result.status_code, 303)
        self.assertTrue(result.url.startswith(CALLBACK + "?"))
        query = parse_qs(urlsplit(result.url).query)
        self.assertEqual(query["state"], [self.params["state"]])
        self.assertEqual(self.client.post("/mcp/authorize", data, secure=True).status_code, 400)
        return dict(code=query["code"][0], grant_type="authorization_code", code_verifier=self.verifier,
                    redirect_uri=CALLBACK, resource=RESOURCE)

    def inspect(self, raw, **kwargs):
        headers = {"Authorization": "Bearer " + settings.MCP_SERVICE_KEY, **kwargs}
        return self.service.post("/api/mcp/introspect", {"token": raw}, secure=True, headers=headers,
                                 content_type="application/json")

    def test_discovery_registration_redirects(self):
        metadata = self.app.get("/.well-known/oauth-authorization-server", secure=True).json()
        self.assertEqual(metadata["issuer"], settings.ACCOUNTS_ORIGIN)
        self.assertEqual(metadata["code_challenge_methods_supported"], ["S256"])
        for uri in ["https://chatgpt.com/connector_platform_oauth_redirect",
                    "https://claude.ai/api/mcp/auth_callback", "http://[::1]:1234/callback"]:
            self.assertEqual(self.register(uri).status_code, 201)
        for uri in ["https://example.com/callback", CALLBACK + "#x", CALLBACK + "?next=https://x",
                    "https://chatgpt.com@other.example/connector_platform_oauth_redirect", None,
                    "http://127.0.0.1:70000/callback", "http://localhost:8989\\@example.com/"]:
            self.assertEqual(self.register(uri).status_code, 400)
        for bad in [dict(client_id=str(uuid4())), dict(resource="https://other.example"),
                    dict(scope="openid"), dict(code_challenge_method="plain"), dict(code_challenge="x"),
                    dict(redirect_uri=CALLBACK + "x"), dict(redirect_uri="http://localhost:8765/callback")]:
            self.assertEqual(self.client.get("/mcp/authorize", {**self.params, **bad},
                                             secure=True).status_code, 400)

    def test_login_denial_and_csrf(self):
        client = Client(enforce_csrf_checks=True)
        response = client.get("/mcp/authorize", self.params, secure=True)
        target = parse_qs(urlsplit(response.url).query)["next"][0]
        self.assertTrue(target.startswith("/mcp/authorize?"))
        login = self.app.post("/login/", {"username": self.user.email, "password": "test-password",
                                         "next": target}, secure=True)
        self.assertEqual(login.url, target)
        client.force_login(self.user)
        page = client.get(target, secure=True)
        data = {"ticket": page.context["ticket"], "action": "deny"}
        self.assertEqual(client.post("/mcp/authorize", data, secure=True).status_code, 403)
        self.assertEqual(client.post("/connections/", data, secure=True).status_code, 403)
        data["csrfmiddlewaretoken"] = page.context["csrf_token"]
        result = client.post("/mcp/authorize", data, secure=True, HTTP_ORIGIN="https://testserver")
        self.assertIn("error=access_denied", result.url)
        self.assertFalse(ConnectorGrant.objects.exists())

    def test_pkce_code_binding_and_replay(self):
        data = self.grant(finance="write", perky="read")
        for bad in [dict(code_verifier=token_urlsafe(32)), dict(client_id=str(uuid4())),
                    dict(redirect_uri=CALLBACK + "x"), dict(resource="https://other.example")]:
            self.assertEqual(self.form("token", **{**data, **bad}).status_code, 400)
        response = self.form("token", **data)
        self.assertIn("no-store", response["Cache-Control"])
        raw = response.json()["access_token"]
        self.assertFalse(ConnectorCredential.objects.filter(pk=raw).exists())
        result = self.inspect(raw).json()
        self.assertEqual(result["aud"], RESOURCE)
        self.assertEqual(result["subject"], str(self.user.pk))
        self.assertEqual(result["householdId"], str(self.member.household_id))
        self.assertEqual(result["clientId"], self.client_id)
        self.assertEqual(result["permissions"], ["finance.read", "finance.write", "perky.read"])
        self.assertEqual(self.form("token", **data).status_code, 400)
        self.assertFalse(self.inspect(raw).json()["active"])

    def test_rotation_and_replay_invalidate_family(self):
        pair = self.form("token", **self.grant(inventory="write")).json()
        data = dict(grant_type="refresh_token", refresh_token=pair["refresh_token"])
        self.assertFalse(self.inspect(pair["refresh_token"]).json()["active"])
        self.assertEqual(self.form("token", scope="finance", **data).status_code, 400)
        self.assertEqual(self.form("token", client_id=str(uuid4()), **data).status_code, 400)
        renewed = self.form("token", **data).json()
        self.assertNotEqual(renewed["refresh_token"], data["refresh_token"])
        self.assertTrue(self.inspect(renewed["access_token"]).json()["active"])
        self.assertEqual(self.form("token", **data).status_code, 400)
        self.assertFalse(self.inspect(renewed["access_token"]).json()["active"])

    def test_updates_acl_downgrade_and_revocation(self):
        pair = self.form("token", **self.grant(inventory="read")).json()
        raw = pair["access_token"]
        info = self.inspect(raw).json()
        self.assertEqual(info["permissions"], ["inventory.read"])
        self.assertContains(self.client.get("/connections/", secure=True), "Test client")
        data = dict(grant=info["grantId"], action="update", version="1", finance="read", inventory="write")
        self.assertEqual(self.client.post("/connections/", data, secure=True).status_code, 302)
        self.client.post("/connections/", {**data, "finance": "write"}, secure=True)
        self.assertEqual(self.inspect(raw).json()["permissions"], ["finance.read", "inventory.read", "inventory.write"])
        self.user.groups.remove(Group.objects.get(name="inventory"))
        self.assertEqual(self.inspect(raw).json()["permissions"], ["finance.read"])
        self.member.role = "owner"
        self.member.save()
        self.assertFalse(self.inspect(raw).json()["active"])
        self.assertEqual(self.client.get("/mcp/authorize", self.params, secure=True).status_code, 403)
        self.member.role = "partner"
        self.member.save()
        self.assertEqual(self.client.post("/connections/", {**data, "action": "revoke"}, secure=True).status_code, 302)
        self.assertFalse(self.inspect(raw).json()["active"])
        self.assertEqual(self.form("token", grant_type="refresh_token",
                                   refresh_token=pair["refresh_token"]).status_code, 400)

    def test_cannot_modify_other_users_grants_or_inject_domains(self):
        raw = self.form("token", **self.grant(perky="read")).json()["access_token"]
        info = self.inspect(raw).json()
        other = User.objects.create_user("other@example.test")
        HouseholdMember.objects.create(user=other, role="owner", household=self.member.household)
        other.groups.add(Group.objects.get(name="inventory"))
        self.client.force_login(other)
        self.assertNotContains(self.client.get("/connections/", secure=True), "Test client")
        data = dict(grant=info["grantId"], action="revoke")
        self.assertEqual(self.client.post("/connections/", data, secure=True).status_code, 403)
        page = self.client.get("/mcp/authorize", self.params, secure=True)
        self.assertNotContains(page, "Finance")
        payload = dict(action="allow", ticket=page.context["ticket"], finance="read")
        self.assertEqual(self.client.post("/mcp/authorize", payload, secure=True).status_code, 400)
        self.assertTrue(self.inspect(raw).json()["active"])
        self.member.household = Household.objects.create(name="Other")
        self.member.save()
        self.assertFalse(self.inspect(raw).json()["active"])

    def test_service_isolation_expiry_and_revocation_endpoint(self):
        pair = self.form("token", **self.grant(perky="write")).json()
        raw = pair["access_token"]
        for extra in [{"Origin": "https://evil.test"}, {"Authorization": "Bearer " + raw}]:
            self.assertEqual(self.inspect(raw, **extra).status_code, 403)
        self.service.cookies["session"] = "dummy"
        self.assertEqual(self.inspect(raw).status_code, 403)
        self.service.cookies.clear()
        result = self.inspect(raw)
        self.assertIn("no-store", result["Cache-Control"])
        self.assertTrue(result.json()["active"])
        ConnectorCredential.objects.filter(kind="access").update(expires=timezone.now())
        self.assertFalse(self.inspect(raw).json()["active"])
        self.assertEqual(self.form("revoke", token=pair["refresh_token"]).status_code, 200)
        self.assertEqual(self.form("token", grant_type="refresh_token",
                                   refresh_token=pair["refresh_token"]).status_code, 400)

    def test_connector_levels(self):
        page = self.client.get("/mcp/authorize", self.params, secure=True)
        for label in ["No access", "Read only", "Full access", "Custom"]:
            self.assertContains(page, label)
        fields = dict(finance="off", perky="off", inventory="off")
        pair = self.form("token", **self.grant(level="write", **fields)).json()
        info = self.inspect(pair["access_token"]).json()
        self.assertEqual(len(info["permissions"]), 6)
        page = self.client.get("/connections/", secure=True)
        self.assertContains(page, 'name="level" value="write" checked')
        update = dict(grant=info["grantId"], action="update", version="1", level="read", **fields)
        self.client.post("/connections/", update, secure=True)
        self.assertEqual(self.inspect(pair["access_token"]).json()["permissions"],
                         ["finance.read", "perky.read", "inventory.read"])
        update.pop("finance")
        self.client.post("/connections/", {**update, "level": "write", "version": "2"}, secure=True)
        self.assertEqual(len(self.inspect(pair["access_token"]).json()["permissions"]), 3)
