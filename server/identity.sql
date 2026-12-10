-- Run in the shared directory database. Each app role receives only the ability
-- to resolve a verified external identity, never access to the identity table.
CREATE SCHEMA IF NOT EXISTS nellits;
REVOKE ALL ON SCHEMA nellits FROM PUBLIC;
CREATE TABLE IF NOT EXISTS nellits.identities (
    issuer text NOT NULL,
    subject text NOT NULL,
    user_id uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (issuer, subject)
);
CREATE INDEX IF NOT EXISTS identities_user_id ON nellits.identities (user_id);
CREATE OR REPLACE FUNCTION nellits.resolve_identity(text, text) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    INSERT INTO nellits.identities AS i (issuer, subject) VALUES ($1, $2)
    ON CONFLICT (issuer, subject) DO UPDATE SET subject = EXCLUDED.subject
    RETURNING i.user_id;
$$;
REVOKE ALL ON FUNCTION nellits.resolve_identity(text, text) FROM PUBLIC;
GRANT USAGE ON SCHEMA nellits TO nellits_blueprint, nellits_packages, nellits_todos, nellits_inventory;
GRANT EXECUTE ON FUNCTION nellits.resolve_identity(text, text) TO nellits_blueprint, nellits_packages, nellits_todos, nellits_inventory;
