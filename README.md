# Nellits Accounts

The Accounts service runs the pinned Keycloak distribution, with a private Nellits realm and a separate OIDC client for each web app. Users register at the shared hosted login page and receive access to the four apps by default. An administrator can adjust group memberships per user. On first sign-in, the shared directory in Postgres assigns a permanent UUID to the verified issuer and subject. The identity bindings are independent of Keycloak and can be linked to a replacement provider. Each app keeps its own host-only signed session.

Railway supplies the PostgreSQL connection, bootstrap credentials, application origins and client secrets. A fresh realm is imported only when absent. Apply changes to an existing realm through the admin API. Never commit an export containing users or secrets.

The shared FastAPI integration lives in `packages/nellits-web`.
