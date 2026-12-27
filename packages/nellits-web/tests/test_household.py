"""Exercise the shared client without a real provider, directory or network."""
import os
import time
from unittest import TestCase
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from nellits_web.login import CurrentUserId, household_context, install_login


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
        self.sid = "s" * 43
        self.expires = int(time.time()) + 29 * 86400
        with patch("nellits_web.login.OAuth") as oauth, patch("nellits_web.login.create_engine") as engine:
            client = oauth.return_value.register.return_value
            self.claims = {
                "iss": self.issuer, "sub": self.subject, "nellits_apps": ["inventory"],
                "email": "test@example.test", "name": "Test",
                "sid": self.sid, "nellits_session_exp": self.expires,
            }
            client.authorize_access_token = AsyncMock(return_value={"userinfo": self.claims})
            client.load_server_metadata = AsyncMock(return_value={"end_session_endpoint": self.issuer + "/logout"})
            engine.return_value.begin.return_value.__enter__.return_value.scalar.return_value = self.directory_user
            install_login(app, "inventory")

        @app.get("/context")
        async def context(request: Request, user: CurrentUserId):
            return await household_context(request, "inventory")

        self.client = TestClient(app, base_url=self.app_origin, follow_redirects=False)
        self.addCleanup(self.client.close)
        transport = patch("nellits_web.login.httpx.AsyncClient")
        self.http = transport.start()
        self.addCleanup(transport.stop)
        self.check = AsyncMock(return_value=httpx.Response(200, json={"active": True, "expires_at": self.expires}))
        self.post = AsyncMock()

        async def dispatch(url, **kwargs):
            if url.endswith("/api/session/check"):
                return await self.check(url, **kwargs)
            return await self.post(url, **kwargs)

        self.http.return_value.__aenter__.return_value.post.side_effect = dispatch
        self.post.return_value = httpx.Response(200, json=self.grant)

    def sign_in(self):
        self.assertEqual(self.client.get("/api/session/callback").status_code, 303)

    def test_verified_subject_separate_from_public_identity(self):
        self.assertEqual(self.client.get("/context").status_code, 401)
        self.sign_in()
        self.assertEqual(self.client.get("/api/session/me").json(), {
            "id": self.directory_user, "email": "test@example.test", "name": "Test",
        })
        self.post.assert_not_called()
        self.assertEqual(self.client.get("/context?subject=forged").json(), self.grant)
        self.assertEqual(self.check.await_count, 2)
        self.check.assert_awaited_with(
            "https://accounts.example.test/api/session/check",
            auth=("inventory", os.environ["OIDC_CLIENT_SECRET"]),
            json={"sid": self.sid, "sub": self.subject},
        )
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

    def test_missing_key_or_changed_issuer_does_not_contact_household_api(self):
        self.sign_in()
        with patch.dict(os.environ, {"PERMISSIONS_KEY": ""}):
            self.assertEqual(self.client.get("/context").status_code, 503)
            self.assertEqual(self.client.get("/api/session/me").status_code, 200)
        with patch.dict(os.environ, {"OIDC_ISSUER": "https://other.example.test/realms/nellits"}):
            self.assertEqual(self.client.get("/context").status_code, 401)
        self.post.assert_not_called()

    def test_cookie_survives_hour_but_cannot_extend_central_deadline(self):
        response = self.client.get("/api/session/callback")
        cookie = response.headers["set-cookie"].lower()
        for term in ("__host-inventory=", "max-age=2592000", "secure", "httponly", "samesite=lax"):
            self.assertIn(term, cookie)
        self.assertNotIn("domain=", cookie)
        with patch("time.time", return_value=self.expires - 1):
            me = self.client.get("/api/session/me")
            self.assertEqual(me.status_code, 200)
            self.assertEqual(me.headers["cache-control"], "no-store")
        with patch("time.time", return_value=self.expires):
            self.assertEqual(self.client.get("/api/session/me").status_code, 401)
        self.assertEqual(self.check.await_count, 1)

    def test_revoked_session_clears_cookie_and_denies_protected_request(self):
        self.sign_in()
        self.assertEqual(self.client.get("/context").status_code, 200)
        self.check.return_value = httpx.Response(200, json={"active": False})
        self.assertEqual(self.client.get("/context").status_code, 401)
        self.assertNotIn("__Host-inventory", self.client.cookies)
        self.assertEqual(self.client.get("/api/session/me").status_code, 401)
        self.assertEqual(self.post.await_count, 1)

    def test_central_check_denies_bad_responses_without_leaking_details(self):
        self.sign_in()
        for code, data, expected in (
            (403, {}, 403), (401, {}, 503), (503, {}, 503), (302, {}, 503),
            (200, {"active": 1, "expires_at": self.expires}, 503),
            (200, {"active": True}, 503),
        ):
            with self.subTest(code=code, data=data):
                self.check.return_value = httpx.Response(code, json=data)
                self.assertEqual(self.client.get("/context").status_code, expected)
        self.check.side_effect = httpx.ConnectError("private details")
        response = self.client.get("/context")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private details", response.text)
        self.post.assert_not_called()

    def test_session_shortened_after_login_is_invalid(self):
        self.sign_in()
        self.check.return_value = httpx.Response(200, json={"active": True, "expires_at": 1})
        self.assertEqual(self.client.get("/api/session/me").status_code, 401)

    def test_reject_missing_or_expired_session_claims(self):
        for key, value in (("sid", None), ("sid", "short"), ("nellits_session_exp", 1),
                           ("nellits_session_exp", str(self.expires))):
            with self.subTest(key=key, value=value), patch.dict(self.claims, {key: value}):
                self.assertEqual(self.client.get("/api/session/callback").status_code, 401)
                self.assertEqual(self.client.get("/api/session/me").status_code, 401)

    def test_logout_clears_host_session_and_redirects_to_accounts(self):
        self.sign_in()
        response = self.client.post("/api/session/logout", headers={"Origin": self.app_origin})
        self.assertTrue(response.json()["redirect"].startswith(self.issuer + "/logout?"))
        self.assertEqual(self.client.get("/api/session/me").status_code, 401)
