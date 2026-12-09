-- +goose Up
SET LOCAL lock_timeout = '5s';

-- old workers schedule from the order's available_at. adoption parks that
-- timestamp at infinity; only new workers read this finite schedule. leases,
-- epochs and order revisions remain on the original order.
CREATE TABLE control.infrastructure_certificate_progress (
    order_id text PRIMARY KEY,
    protocol smallint NOT NULL DEFAULT 2 CHECK (protocol >= 2),
    relay_order_id text UNIQUE REFERENCES control.relay_certificate_orders(id),
    ingress_order_id text UNIQUE REFERENCES control.ingress_certificate_orders(id),
    available_at timestamptz NOT NULL CHECK (isfinite(available_at)),
    authorizations jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(authorizations) = 'array'),
    CHECK (num_nonnulls(relay_order_id, ingress_order_id) = 1),
    CHECK (order_id = coalesce(relay_order_id, ingress_order_id))
);

-- save cache bounds before a provider write, including writes whose response
-- is lost. readiness belongs to a particular receipt, not a process timer.
CREATE TABLE control.dns_challenge_cache (
    zone_id text NOT NULL,
    record_name text NOT NULL,
    desired_digest bytea NOT NULL CHECK (octet_length(desired_digest) = 32),
    cache_seconds bigint NOT NULL CHECK (cache_seconds >= 0 AND cache_seconds <= 4294967295),
    change_id text,
    ready_at timestamptz,
    PRIMARY KEY (zone_id, record_name),
    CHECK ((change_id IS NULL) = (ready_at IS NULL))
);

-- carry forward existing runtime writers' effective grants, not ownership.
-- +goose StatementBegin
DO $$
DECLARE writer record;
BEGIN
    FOR writer IN SELECT DISTINCT acl.grantee FROM pg_class relation,
        LATERAL aclexplode(relation.relacl) acl
        WHERE relation.oid IN ('control.relay_certificate_orders'::regclass,'control.ingress_certificate_orders'::regclass)
          AND acl.privilege_type='UPDATE' AND acl.grantee<>relation.relowner
    LOOP
        EXECUTE format('GRANT SELECT,INSERT,UPDATE ON control.infrastructure_certificate_progress TO %s',
            CASE WHEN writer.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(writer.grantee)) END);
    END LOOP;
    FOR writer IN SELECT DISTINCT acl.grantee FROM pg_class relation,
        LATERAL aclexplode(relation.relacl) acl
        WHERE relation.oid='control.dns_challenge_changes'::regclass
          AND acl.privilege_type='UPDATE' AND acl.grantee<>relation.relowner
    LOOP
        EXECUTE format('GRANT SELECT,INSERT,UPDATE ON control.dns_challenge_cache TO %s',
            CASE WHEN writer.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(writer.grantee)) END);
    END LOOP;
END;
$$;
-- +goose StatementEnd
