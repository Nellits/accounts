"""Exercise the shared client without a real provider, directory or network."""
import os
from unittest import TestCase
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from nellits_web.login import household_context, install_login


class ContextTests(TestCase):
    def setUp(self):
        self.issuer = "https://accounts.example.test/realms/nellits"
        self.subject, self.directory_user = str(uuid4()), str(uuid4())
        self.app_origin = "https://inventory.example.test"
        self.grant = {"householdId": str(uuid4()), "role": "member", "permissions": ["purchases.link"]}
        env = patch.dict(os.environ, {
            "OIDC_ISSUER": self.issuer, "APP_PUBLIC_URL": self.app_origin,
            "APP_SESSION_SECRET": uuid4().hex, "OIDC_CLIENT_SECRET": uuid4().hex,
            "PERMISSIONS_KEY": uuid4().hex, "IDENTITY_DATABASE_URL": "unused", "AUTH_DEV_USER_ID": "",
        })
        env.start()
        self.addCleanup(env.stop)
        app = FastAPI()
        with patch("nellits_web.login.OAuth") as oauth, patch("nellits_web.login.create_engine") as engine:
            client = oauth.return_value.register.return_value
            client.authorize_access_token = AsyncMock(return_value={"userinfo": {
                "iss": self.issuer, "sub": self.subject, "nellits_apps": ["inventory"],
                "email": "test@example.test", "name": "Test",
            }})
            engine.return_value.begin.return_value.__enter__.return_value.scalar.return_value = self.directory_user
            install_login(app, "inventory")

        @app.get("/context")
        async def context(request: Request):
            return await household_context(request, "inventory")

        self.client = TestClient(app, base_url=self.app_origin, follow_redirects=False)
        self.addCleanup(self.client.close)
        transport = patch("nellits_web.login.httpx.AsyncClient")
        self.http = transport.start()
        self.addCleanup(transport.stop)
        self.post = self.http.return_value.__aenter__.return_value.post
        self.post.return_value = httpx.Response(200, json=self.grant)

    def sign_in(self):
        self.assertEqual(self.client.get("/api/session/callback").status_code, 303)

    def test_verified_subject_separate_from_public_identity(self):
        self.assertEqual(self.client.get("/context").status_code, 401)
        self.sign_in()
        self.assertEqual(self.client.get("/api/session/me").json(), {
            "id": self.directory_user, "email": "test@example.test", "name": "Test",
        })
        self.http.assert_not_called()
        self.assertEqual(self.client.get("/context?subject=forged").json(), self.grant)
        self.post.assert_awaited_once_with(
            "https://accounts.example.test/api/household/context",
            headers={"Authorization": "Bearer " + os.environ["PERMISSIONS_KEY"], "X-Nellits-App": "inventory"},
            json={"issuer": self.issuer, "subject": self.subject},
        )
        self.assertFalse(self.http.call_args.kwargs["follow_redirects"])

    def test_revocation_and_failed_checks_are_not_cached(self):
        self.sign_in()
        self.assertEqual(self.client.get("/context").status_code, 200)
        for status, data, expected in [
            (403, {}, 403), (500, {}, 503), (302, {}, 503),
            (200, {**self.grant, "permissions": "purchases.link"}, 503),
            (200, {**self.grant, "role": "admin"}, 503),
            (200, {**self.grant, "householdId": "bad"}, 503),
        ]:
            with self.subTest(status=status, data=data):
                self.post.return_value = httpx.Response(status, json=data)
                self.assertEqual(self.client.get("/context").status_code, expected)
        self.post.side_effect = httpx.ConnectError("internal provider details")
        failed = self.client.get("/context")
        self.assertEqual(failed.status_code, 503)
        self.assertNotIn("internal provider details", failed.text)

    def test_missing_key_or_changed_issuer_does_not_contact_accounts(self):
        self.sign_in()
        with patch.dict(os.environ, {"PERMISSIONS_KEY": ""}):
            self.assertEqual(self.client.get("/context").status_code, 503)
            self.assertEqual(self.client.get("/api/session/me").status_code, 200)
        with patch.dict(os.environ, {"OIDC_ISSUER": "https://other.example.test/realms/nellits"}):
            self.assertEqual(self.client.get("/context").status_code, 401)
        self.http.assert_not_called()
