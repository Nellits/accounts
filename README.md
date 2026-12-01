# Nellits Accounts

The Accounts service runs the pinned Keycloak distribution, with a private Nellits realm and a separate OIDC client for each web app. Production users are provisioned by an administrator. Each user has a permanent administrator-assigned `nellits_user_id` UUID and group memberships identifying the apps they may use. Export these identity bindings when changing providers. Each app keeps its own host-only signed session.

Railway supplies the PostgreSQL connection, bootstrap credentials, application origins and client secrets. A fresh realm is imported only when absent. Apply changes to an existing realm through the admin API. Never commit an export containing users or secrets.

The shared FastAPI integration lives in `packages/nellits-web`.
