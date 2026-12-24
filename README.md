# Nellits Accounts

Django and Django OAuth Toolkit serve the four first-party apps on Railway. Each app uses a separate confidential OIDC client with the authorization code flow and S256 PKCE. The issuer stays at `<ACCOUNTS_ORIGIN>/realms/nellits`. Each account has a UUID subject. The existing shared directory maps an issuer and subject to the permanent user ID used by the app databases. Preserve those bindings if the issuer changes.

## Deployment

The Docker image runs `server/start.sh`. The PostgreSQL connection in `DATABASE_URL` must allow creating and using the `nellits_accounts` schema. The startup command migrates that schema, syncs one access group and client per app and removes expired sessions and tokens. Signup grants membership in all four groups. Staff can change membership in Django admin. Each app checks its own membership and uses a host-only signed session for up to an hour.

Configure `ACCOUNTS_ORIGIN` as the canonical HTTPS origin, `DJANGO_SECRET_KEY` as a persistent random secret, and `OIDC_SIGNING_KEY` as a private RSA key in PEM format. For each of BLUEPRINT, INVENTORY, PACKAGES and TODOS, configure its `_ORIGIN` and `_CLIENT_SECRET`. Use the application's exact HTTPS origin. Keep these secrets in Railway. To enable email recovery, supply `EMAIL_HOST`, `EMAIL_PORT` (STARTTLS, default 587), `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` and `EMAIL_FROM`.

The shared FastAPI client lives in `packages/nellits-web`. The form styles use the shared UI tokens from `Nellits/shared-components` v0.1.0.
