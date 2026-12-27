"""Host-only app sessions backed by a standard OpenID Connect provider."""
from __future__ import annotations

import os
import time
from typing import Annotated
from urllib.parse import urlencode, urlsplit
from uuid import UUID

import httpx
from sqlalchemy import create_engine, text
from starlette.concurrency import run_in_threadpool

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.starlette_client import OAuth
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.middleware.sessions import SessionMiddleware


def _user(request: Request) -> dict:
    if "session" in request.scope:
        user = request.session.get("user")
        if user and request.session.get("expires", 0) > time.time():
            return user
    raise HTTPException(401, "Sign in to continue")


def user_id(user: Annotated[dict, Depends(_user)]) -> str:
    return user["id"]


CurrentUserId = Annotated[str, Depends(user_id)]


async def household_context(request: Request, app_id: str) -> dict:
    """Check current access for this app's signed-in user. Never trust browser-supplied IDs."""
    _user(request)
    identity = request.session.get("household_identity", {})
    issuer = os.getenv("OIDC_ISSUER", "").rstrip("/")
    if (app_id not in ("finance", "inventory") or identity.get("app") != app_id
            or identity.get("issuer") != issuer or not identity.get("subject")):
        raise HTTPException(401, "Sign in again to use household features")

    key = os.getenv("PERMISSIONS_KEY")
    origin = urlsplit(issuer)
    if (not key or origin.scheme != "https" or not origin.hostname or origin.username is not None
            or origin.query or origin.fragment or origin.path != "/realms/nellits"):
        raise HTTPException(503, "Household permissions unavailable")

    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client:
            response = await client.post(
                f"https://{origin.netloc}/api/household/context",
                headers={"Authorization": f"Bearer {key}", "X-Nellits-App": app_id},
                json={"issuer": issuer, "subject": identity["subject"]},
            )
        if response.status_code == 403:
            raise HTTPException(403, "Household access denied")
        if response.status_code != 200:
            raise ValueError
        data = response.json()
        if (not isinstance(data, dict) or data.get("role") not in ("owner", "member")
                or not isinstance(data.get("householdId"), str)
                or not isinstance(data.get("permissions"), list)
                or not all(isinstance(p, str) for p in data["permissions"])):
            raise ValueError
        return {"householdId": str(UUID(data["householdId"])), "role": data["role"],
                "permissions": data["permissions"]}
    except (httpx.HTTPError, ValueError):
        raise HTTPException(503, "Household permissions unavailable") from None


def install_login(app: FastAPI, app_id: str) -> None:
    production = bool(os.getenv("RAILWAY_ENVIRONMENT_ID"))
    if os.getenv("AUTH_DEV_USER_ID"):
        if production or os.getenv("OIDC_ISSUER"):
            raise RuntimeError("Development login is incompatible with a hosted identity provider")
        return

    issuer = os.environ["OIDC_ISSUER"].rstrip("/")
    origin = os.environ["APP_PUBLIC_URL"].rstrip("/")
    secret = os.environ["APP_SESSION_SECRET"]
    if not origin.startswith("https://") or not issuer.startswith("https://") or len(secret) < 32:
        raise RuntimeError("Configure HTTPS and a strong app session secret")
    directory = create_engine(os.environ["IDENTITY_DATABASE_URL"], pool_pre_ping=True, pool_size=1, max_overflow=2)

    def resolve_identity(issuer: str, subject: str) -> str:
        with directory.begin() as connection:
            identifier = connection.scalar(text("SELECT nellits.resolve_identity(:issuer, :subject)"),
                                           {"issuer": issuer, "subject": subject})
        return str(identifier)

    client = OAuth().register(
        name=app_id,
        client_id=app_id,
        client_secret=os.environ["OIDC_CLIENT_SECRET"],
        server_metadata_url=f"{issuer}/.well-known/openid-configuration",
        client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256"},
    )
    app.add_middleware(SessionMiddleware, secret_key=secret, session_cookie=f"__Host-{app_id}",
                       https_only=True, same_site="lax", max_age=3600)

    @app.middleware("http")
    async def check_browser_origin(request: Request, call_next):
        origin_header = request.headers.get("origin")
        if (request.method not in {"GET", "HEAD", "OPTIONS"} and origin_header
                and origin_header != origin and request.cookies.get(f"__Host-{app_id}")):
            from fastapi.responses import JSONResponse
            return JSONResponse({"detail": "Untrusted request origin"}, status_code=403)
        return await call_next(request)

    @app.get("/api/session/login")
    async def login(request: Request, next: str = "/"):
        target = urlsplit(next)
        if target.scheme or target.netloc or not next.startswith("/") or next.startswith("//") or "\\" in next:
            next = "/"
        request.session["return_to"] = next
        return await client.authorize_redirect(request, f"{origin}/api/session/callback")

    @app.get("/api/session/callback")
    async def callback(request: Request):
        try:
            token = await client.authorize_access_token(request)
        except OAuthError as exc:
            raise HTTPException(401, "Sign-in could not be completed. Start again from the app.") from exc
        claims = token.get("userinfo", {})
        if claims.get("iss") != issuer or app_id not in claims.get("nellits_apps", []):
            raise HTTPException(403, "This account has not been granted access to this app")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise HTTPException(403, "Accounts did not return a valid identity")
        owner = await run_in_threadpool(resolve_identity, issuer, subject)
        destination = request.session.get("return_to", "/")
        request.session.clear()
        request.session["user"] = {"id": owner, "email": claims.get("email"), "name": claims.get("name")}
        if app_id in ("finance", "inventory"):
            # Separate from the public /me projection and the directory-resolved user ID.
            request.session["household_identity"] = {"app": app_id, "issuer": issuer, "subject": subject}
        request.session["expires"] = int(time.time()) + 3600
        return RedirectResponse(origin + destination, status_code=303)

    @app.get("/api/session/me")
    def me(user: Annotated[dict, Depends(_user)]):
        return user

    @app.post("/api/session/logout")
    async def logout(request: Request):
        request.session.clear()
        metadata = await client.load_server_metadata()
        endpoint = metadata.get("end_session_endpoint")
        if endpoint:
            return {"redirect": endpoint + "?" + urlencode({"client_id": app_id, "post_logout_redirect_uri": origin + "/"})}
        return {"redirect": origin + "/"}
