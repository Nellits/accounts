# Nellits Accounts

Django and Django OAuth Toolkit provide single sign-in for Blueprint, Inventory, Packages and Todos. Each app uses a separate confidential OpenID Connect client, authorization code flow and S256 PKCE. Finance is optional and requires explicit access.

**Production** uses accounts.nellits.com. A Partner has owner privileges and shared Finance visibility. New partner invitations use an email-bound, one-time code valid for 24 hours.

## Browser sessions

One Accounts sign-in has a fixed 30-day deadline across all apps in that browser. Opening another app does not restart the clock. Older Accounts sessions keep their original deadline. Existing app cookies without a session binding require one pass through Accounts.

Each app gets its own opaque `sid` and the same Unix timestamp `nellits_session_exp` in the signed ID token. The central cookie stays on Accounts. A protected request must verify the binding with `POST /api/session/check` over HTTPS using HTTP Basic with the configured app slug and OIDC client secret. Send only `{"sid": "...", "sub": "..."}` from the signed identity. Never forward browser cookies or Origin headers. Accept only a 200 response with `active: true` and unexpired `expires_at`. Deny access if Accounts cannot be reached. Inactive sessions require a new sign-in, while a 403 means the app grant was revoked. A 401 from this internal endpoint indicates invalid app credentials.

Confirming sign-out in Accounts ends this browser's session across apps on their next protected request. Other browsers and delegated MCP access keep their separate lifetimes. App and household authorization still apply. Deploy the Accounts migration and endpoint before upgrading clients.

## Household settings

Sign in to Accounts, then open **Your apps → Household settings** at `/household/`. Only household members see this link. Each person belongs to at most one household.

- **Owner** can change roles, enable or disable Finance for a household member and control whether Inventory may link selected purchases from Finance. Both people can be owners. Keep at least one active owner.
- **Member** can see household settings. Membership alone does not grant Finance access.
- **Connected apps** allows purchase linking only when the household switch is on, both apps are configured and the member has access to both. Linking starts off. Inventory must still check permission to edit the item, and Finance must check access to each purchase.

Accounts supplies permission decisions. Transaction import, purchase selection and item updates belong in the consuming apps. The household switch never transfers a transaction feed.

## Verify locally

Run from the repository root with Python 3.13 and a virtual environment. Test settings create temporary signing material, synthetic users and an isolated SQLite database. No production credentials or active PostgreSQL database are needed.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r server/requirements.txt
cd server
python manage.py check --settings=accounts.test_settings
python manage.py makemigrations --check --dry-run --settings=accounts.test_settings
python manage.py test accounts --settings=accounts.test_settings
cd ../packages/nellits-web
python -m pip install -e .
python -m unittest discover -s tests
```

The tests cover bootstrap and role restrictions, signed-in forms and CSRF, original signup defaults, access revocation and service authentication. Test the actual PostgreSQL migration, service-to-service calls and browser sign-in separately before rollout. Never run a hosted service with test settings.

## Deployment configuration

The Docker image runs `server/start.sh`. The PostgreSQL connection in `DATABASE_URL` must allow creating and using the `nellits_accounts` schema. Startup migrates that schema, syncs one access group and client per configured app and removes expired sessions and tokens. This does not create households. New signups receive only the original four groups. Staff manage groups in Django admin.

Configure `ACCOUNTS_ORIGIN` as the canonical HTTPS origin, `DJANGO_SECRET_KEY` as a persistent random secret of at least 50 characters and `OIDC_SIGNING_KEY` as a private RSA key in PEM format. For BLUEPRINT, INVENTORY, PACKAGES and TODOS, configure each app's `_ORIGIN` and `_CLIENT_SECRET`. Use the exact HTTPS app origin without a path and at least 32 characters per secret. Keep secrets in the service's secret store. For email recovery supply `EMAIL_HOST`, `EMAIL_PORT` (STARTTLS, default 587), `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` and `EMAIL_FROM`.

| Optional variable | How to configure it |
| --- | --- |
| `FINANCE_ORIGIN` and `FINANCE_CLIENT_SECRET` | Set both together to register the `finance` OIDC client, or leave both unset. Its callback is `<FINANCE_ORIGIN>/api/session/callback`. Finance authorization requires both the Finance group and an active household membership. |
| `FINANCE_PERMISSIONS_KEY` | Share only between Accounts and the configured Finance backend. |
| `INVENTORY_PERMISSIONS_KEY` | Share only between Accounts and the Inventory backend. |

Each permissions key must be independently random, use 32–128 URL-safe characters (letters, digits, underscore or hyphen) and differ from every other permissions key, Django secret and OIDC client secret. Generate each separately, for example with Python's `secrets.token_urlsafe(32)`. Omitting a key disables that caller's context requests. Keep keys out of frontend bundles, logs, URLs and Git.

## Create a household

After migrations and client sync, select the existing active users by their **Accounts user UUIDs**. Each UUID is an OIDC subject. The [shared directory](server/identity.sql) maps issuer and subject to a separate permanent app user ID. Preserve those bindings when migrating issuers. Do not substitute app user IDs or emails for Accounts UUIDs.

In the configured server environment, run from the directory containing `manage.py` with the two verified UUIDs supplied as environment variables.

```sh
python manage.py bootstrap_household --name "Home" \
  --owner "$FIRST_ACCOUNTS_UUID" --member "$SECOND_ACCOUNTS_UUID"
```

Repeat `--owner` in place of `--member` for two owners. The command creates one household and rejects duplicates, inactive or missing users, and people already enrolled. The entire operation rolls back on failure. Only include `--grant-finance` to enable Finance for every selected person once its client and group exist. Otherwise enable it per person from Household settings. Verify the member list and permissions after setup.

## Shared permissions API

[POST /api/household/context](server/accounts/permissions.py) accepts HTTPS requests from trusted app servers only. Do not send a browser cookie or Origin header. The app must derive the issuer and subject from a verified OIDC sign-in. Never accept them from a user-supplied form. The issuer is exactly `<ACCOUNTS_ORIGIN>/realms/nellits`.

```http
POST /api/household/context HTTP/1.1
Host: accounts.example.test
Content-Type: application/json
X-Nellits-App: inventory
Authorization: Bearer <INVENTORY_PERMISSIONS_KEY>

{"issuer":"https://accounts.example.test/realms/nellits","subject":"d81f4da5-ccf2-4301-ad8e-3f4f545a91f9"}
```

For Finance, set `X-Nellits-App` to `finance` and use its own permissions key. The JSON body accepts only `issuer` and `subject`. An active household member with the calling app's group receives a non-cacheable response like the following.

```json
{"householdId":"c2fd8a65-1224-473d-bcff-219bcddef990","role":"member","permissions":["purchases.link"]}
```

A valid membership may return `permissions: []`. Check explicitly for `purchases.link` at selection and redemption. Match the returned household to the protected resource. Invalid credentials, untrusted requests or missing access return HTTP 403. Deny the operation on any error, including an unavailable Accounts service. Recheck permissions for each protected action so revocation takes effect during an existing app session.

## FastAPI integration

The [FastAPI client](packages/nellits-web/nellits_web/login.py) uses a signed, host-only cookie bounded by the central session deadline. After a fresh Inventory or Finance sign-in, the client retains the verified issuer and subject separately from the public `/api/session/me` response. Its `user.id` remains the directory UUID. Each protected request verifies the Accounts session before resolving the current user.

Set `PERMISSIONS_KEY` on the app backend to the corresponding value from Accounts. For example, the Inventory service uses the value of Accounts' `INVENTORY_PERMISSIONS_KEY`. Pass the server's fixed app ID to the asynchronous helper.

```python
from fastapi import HTTPException
from nellits_web.login import household_context

async def require_purchase_link(request):
    context = await household_context(request, "inventory")
    if "purchases.link" not in context["permissions"]:
        raise HTTPException(403, "Purchase linking is unavailable")
    return context["householdId"]
```

Call this check before linking a purchase and verify local item ownership. The helper returns current permissions, raises HTTP 401 for a missing or outdated session, 403 for denied access and 503 if Accounts cannot be reached or the response is invalid. Normal login and `/api/session/me` do not call the permissions API.

Form styles use the shared tokens from `Nellits/shared-components` v0.1.0.

## Connected apps and AI access

Set the same independent `MCP_SERVICE_KEY` on Accounts and the Nellits MCP gateway. Use 32–128 URL-safe characters. Without it, authorization, registration and token exchange are disabled. Deployment runs the connector migration automatically. Existing OIDC app sign-ins are separate.

Add `https://mcp.nellits.com/mcp` in a compatible client. Accounts publishes authorization metadata at `/.well-known/oauth-authorization-server`. Public clients register using `/mcp/register` and use the authorization code flow with S256 PKCE. Accepted callbacks are explicit ChatGPT and Claude endpoints or HTTP loopback listeners with a port. Registered loopback ports may change between sessions. Code exchange requires the precise URI used at authorization. The only resource is the gateway and the only OAuth scope is `nellits`.

Each connection begins with all permissions off. Partners with Finance access can independently grant Finance and Perky. Partners and owners with Inventory access can grant Inventory. Each domain allows no access, read or read and write. The client name is self-reported. Check the callback and approve only connections you initiated. Use [Connected apps and AI access](https://accounts.nellits.com/connections/) to change a grant or revoke it. Other household members cannot edit your grants. Removing a membership deletes its grants.

The gateway must POST `{"token":"<opaque access token>"}` as JSON to `/api/mcp/introspect` over HTTPS, with `Authorization: Bearer <MCP_SERVICE_KEY>` and no cookies or Origin. Check active status, audience, scope, expiry and permissions on every request. An active response includes the OIDC subject UUID, household ID, grant ID and client ID. The returned permissions reflect both the individual grant and current household and app access. The downstream app still checks its own resource permissions. Changes apply on the next request, though a client may need to refresh its tool list.

Authorization codes last 90 seconds. Access tokens expire after one hour. Refresh tokens rotate on use and expire after 30 days without renewal. Replaying a consumed code or refresh token invalidates the connection. Credentials are stored as digests. Never log token bodies. Clients can revoke a grant through `/mcp/revoke` with a form-encoded client ID and token.
