import base64
import hashlib
import json
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from django.conf import settings
from django.contrib.sessions.models import Session
from django.core.management import call_command
from django.test import Client, TestCase
from django.utils import timezone

from .models import AppSession, Household, HouseholdMember, User
from .views import AUTHORIZE_PATH

OIDC = settings.OIDC_PATH + "/protocol/openid-connect/"
VERIFIER = "v" * 48


def basic(app):
    value = f"{app}:{settings.CLIENTS[app]['secret']}".encode()
    return "Basic " + base64.b64encode(value).decode()


class WebSessionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("sync_clients")
        cls.user = User.objects.create_user("owner@example.test", "local-test-password")
        cls.member = HouseholdMember.objects.create(
            user=cls.user, household=Household.objects.create(name="Home"), role=HouseholdMember.OWNER
        )
        from django.contrib.auth.models import Group
        cls.user.groups.add(*Group.objects.filter(name__in=settings.CLIENTS))

    def setUp(self):
        response = self.client.post("/login/", {
            "username": self.user.email, "password": "local-test-password",
        }, secure=True)
        self.assertEqual(response.status_code, 302)
        self.cookie = response.cookies[settings.SESSION_COOKIE_NAME]
        self.session = Session.objects.get(pk=self.cookie.value)

    def code(self, app, browser=None, **extra):
        response = (browser or self.client).get(AUTHORIZE_PATH, {
            "client_id": app, "redirect_uri": settings.CLIENTS[app]["origin"] + "/api/session/callback",
            "response_type": "code", "scope": "openid profile email", "nonce": "example",
            "state": "test-state", "code_challenge_method": "S256",
            "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("="),
            **extra,
        }, secure=True)
        self.assertEqual(response.status_code, 302)
        return parse_qs(urlsplit(response["Location"]).query)["code"][0]

    def exchange(self, app, code):
        return Client().post(OIDC + "token", {
            "client_id": app, "redirect_uri": settings.CLIENTS[app]["origin"] + "/api/session/callback",
            "grant_type": "authorization_code", "code": code, "code_verifier": VERIFIER,
        }, secure=True, HTTP_AUTHORIZATION=basic(app))

    def claims(self, app, **kwargs):
        tokens = self.exchange(app, self.code(app, **kwargs))
        self.assertEqual(tokens.status_code, 200, tokens.content)
        return json.loads(base64.urlsafe_b64decode(tokens.json()["id_token"].split(".")[1] + "=="))

    def check(self, app, claims, **kwargs):
        return Client().post("/api/session/check", {"sid": claims["sid"], "sub": claims["sub"]},
                             secure=True, content_type="application/json",
                             HTTP_AUTHORIZATION=basic(app), **kwargs)

    def test_all_clients_share_one_deadline_and_logout_revokes_only_this_browser(self):
        self.assertIn(int(self.cookie["max-age"]), (2591999, 2592000))
        deadline = int(self.session.expire_date.timestamp())
        by_app = {app: self.claims(app) for app in settings.CLIENTS}
        self.assertEqual(len({claims["sid"] for claims in by_app.values()}), len(settings.CLIENTS))
        for app, claims in by_app.items():
            self.assertEqual(claims["nellits_session_exp"], deadline)
            self.assertLess(claims["exp"], deadline)
            self.assertNotIn(self.cookie.value, json.dumps(claims))
            check = self.check(app, claims)
            self.assertEqual(check.json(), {"active": True, "expires_at": deadline})
            self.assertIn("no-store", check["Cache-Control"])
        other = Client()
        other.force_login(self.user)
        own = self.claims("inventory", browser=other)
        self.client.post("/logout/", secure=True)
        for app, claims in by_app.items():
            self.assertEqual(self.check(app, claims).json(), {"active": False})
        self.assertTrue(self.check("inventory", own).json()["active"])

    def test_id_subject_and_service_binding(self):
        claims = self.claims("blueprint", accounts_sid="x" * 43)
        self.assertNotEqual(claims["sid"], "x" * 43)
        self.assertEqual(self.check("inventory", claims).json(), {"active": False})
        other = User.objects.create_user("another@example.test")
        wrong = dict(claims, sub=str(other.pk))
        self.assertEqual(self.check("blueprint", wrong).json(), {"active": False})
        self.assertEqual(self.check("blueprint", claims, HTTP_ORIGIN=settings.ACCOUNTS_ORIGIN).status_code, 401)
        self.assertEqual(Client().post("/api/session/check", secure=True).status_code, 401)
        self.assertEqual(self.client.post("/api/session/check", secure=True,
                                         HTTP_AUTHORIZATION=basic("blueprint")).status_code, 401)

    def test_revocation_between_authorization_and_exchange_and_after_logout(self):
        code = self.code("inventory")
        claims = self.claims("todos")
        self.client.post(OIDC + "logout", {
            "allow": "true", "client_id": "todos", "post_logout_redirect_uri": settings.CLIENTS["todos"]["origin"] + "/",
        }, secure=True)
        self.assertFalse(AppSession.objects.exists())
        self.assertEqual(self.exchange("inventory", code).status_code, 400)
        self.assertEqual(self.check("todos", claims).json(), {"active": False})

    def test_current_grants_password_and_expiry(self):
        claims = self.claims("finance")
        other = self.claims("packages")
        self.member.delete()
        self.assertEqual(self.check("finance", claims).status_code, 403)
        self.user.groups.clear()
        self.assertEqual(self.check("packages", other).status_code, 403)
        self.user.set_password("a fresh password")
        self.user.save()
        self.assertEqual(self.check("packages", other).json(), {"active": False})

    def test_expired_sessions_fail_before_cleanup(self):
        claims = self.claims("inventory")
        Session.objects.filter(pk=self.session.pk).update(expire_date=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.check("inventory", claims).json(), {"active": False})


class DuplicateLoginTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("sync_clients")
        cls.user = User.objects.create_user("login@example.test", "local-test-password")
        from django.contrib.auth.models import Group
        cls.user.groups.add(Group.objects.get(name="finance"))
        HouseholdMember.objects.create(
            user=cls.user, household=Household.objects.create(name="Home"), role=HouseholdMember.OWNER
        )

    def setUp(self):
        self.browser = Client(enforce_csrf_checks=True, HTTP_HOST="accounts.example.test",
                              HTTP_ORIGIN=settings.ACCOUNTS_ORIGIN)
        self.target = AUTHORIZE_PATH + "?" + urlencode({
            "client_id": "finance", "redirect_uri": settings.CLIENTS["finance"]["origin"] + "/api/session/callback",
            "response_type": "code", "scope": "openid profile email", "nonce": "example",
            "state": "test-state", "code_challenge_method": "S256",
            "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("="),
        })
        self.url = "/login/?" + urlencode({"next": self.target})
        self.page = self.browser.get(self.url, secure=True)
        self.data = {"username": self.user.email, "password": "local-test-password",
                     "csrfmiddlewaretoken": str(self.page.context["csrf_token"]), "next": self.target}

    def sign_in(self):
        response = self.browser.post(self.url, self.data, secure=True)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], self.target)

    def test_interrupted_redirect_resumes_original_finance_authorization(self):
        self.sign_in()
        session = self.browser.session.session_key
        with patch("django.contrib.auth.views.auth_login") as login:
            retry = self.browser.post(self.url, self.data, secure=True)
        login.assert_not_called()
        self.assertEqual(retry.status_code, 303)
        self.assertEqual(retry["Location"], self.target)
        self.assertEqual(self.browser.session.session_key, session)
        auth = self.browser.get(retry["Location"], secure=True)
        self.assertEqual(auth.status_code, 302)
        query = parse_qs(urlsplit(auth["Location"]).query)
        self.assertEqual(query["state"], ["test-state"])
        tokens = Client().post(OIDC + "token", {
            "client_id": "finance", "redirect_uri": settings.CLIENTS["finance"]["origin"] + "/api/session/callback",
            "grant_type": "authorization_code", "code": query["code"][0], "code_verifier": VERIFIER,
        }, secure=True, HTTP_AUTHORIZATION=basic("finance"))
        self.assertEqual(tokens.status_code, 200)
        self.assertIn("id_token", tokens.json())

    def test_reject_other_origins_forms_and_expired_retries(self):
        self.sign_in()
        for changes, headers in [
            ({"next": "/connections/"}, {}),
            ({"csrfmiddlewaretoken": "x" * 64}, {}),
            ({"csrfmiddlewaretoken": ""}, {}),
            ({}, {"HTTP_ORIGIN": "https://other.example.test"}),
        ]:
            response = self.browser.post(self.url, {**self.data, **changes}, secure=True, **headers)
            self.assertEqual(response.status_code, 403)
        session = self.browser.session
        session["login_retry_until"] = 0
        session.save()
        self.assertEqual(self.browser.post(self.url, self.data, secure=True).status_code, 403)
        self.browser.logout()
        self.assertEqual(self.browser.post(self.url, self.data, secure=True).status_code, 403)

    def test_submit_guard_is_limited_to_login(self):
        nonce = self.page.wsgi_request.login_nonce
        self.assertContains(self.page, f'nonce="{nonce}"')
        self.assertContains(self.page, 'id="sign-in"')
        self.assertContains(self.page, '/static/login.js')
        self.assertIn(f"script-src 'nonce-{nonce}'", self.page["Content-Security-Policy"])
        failed = self.browser.post(self.url, {**self.data, "password": "wrong"}, secure=True)
        self.assertContains(failed, "The email or password is incorrect.")
        self.assertNotEqual(failed.wsgi_request.login_nonce, nonce)
        register = self.browser.get("/register/", secure=True)
        self.assertNotContains(register, "login.js")
        self.assertNotIn("script-src", register["Content-Security-Policy"])
