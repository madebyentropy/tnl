-- +goose Up
SET LOCAL lock_timeout = '5s';

CREATE TABLE control.ingress_certificates (
    origin text PRIMARY KEY CHECK (length(origin) BETWEEN 1 AND 2048),
    ingress_pool_id text NOT NULL REFERENCES control.ingress_pools(id),
    hostname text NOT NULL UNIQUE CHECK (length(hostname) BETWEEN 1 AND 253),
    managed boolean NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    certificate_pem bytea,
    private_key_ciphertext bytea,
    private_key_storage_key_id text,
    not_after timestamptz,
    renew_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK ((certificate_pem IS NULL) = (private_key_ciphertext IS NULL)),
    CHECK ((certificate_pem IS NULL) = (private_key_storage_key_id IS NULL)),
    CHECK ((certificate_pem IS NULL) = (not_after IS NULL)),
    CHECK ((certificate_pem IS NULL) = (renew_at IS NULL)),
    CHECK (updated_at >= created_at)
);

-- use the same order fields and lease fences as relay certificate work.
CREATE TABLE control.ingress_certificate_orders (
    id text PRIMARY KEY CHECK (id <> ''),
    origin text NOT NULL REFERENCES control.ingress_certificates(origin),
    account_id text NOT NULL REFERENCES control.acme_accounts(id),
    tls_server_name text NOT NULL CHECK (tls_server_name <> ''),
    private_key_ciphertext bytea NOT NULL CHECK (octet_length(private_key_ciphertext) > 29),
    private_key_storage_key_id text NOT NULL CHECK (private_key_storage_key_id <> ''),
    csr_der bytea NOT NULL CHECK (octet_length(csr_der) > 0),
    csr_digest bytea NOT NULL CHECK (octet_length(csr_digest) = 32),
    state text NOT NULL CHECK (state IN (
        'pending', 'authorizing', 'presenting', 'presented', 'validating', 'authorization_cleaning',
        'ready_to_finalize', 'finalizing', 'cleaning', 'failed_cleaning', 'complete', 'failed'
    )),
    order_revision bigint NOT NULL DEFAULT 1 CHECK (order_revision >= 1),
    order_url text,
    finalize_url text,
    certificate_url text,
    authorization_url text,
    authorization_expires_at timestamptz,
    challenge_url text,
    challenge_token text,
    challenge_digest bytea,
    presentation_reference text UNIQUE,
    certificate_pem bytea,
    not_before timestamptz,
    not_after timestamptz,
    renew_at timestamptz,
    work_owner text,
    work_epoch bigint NOT NULL DEFAULT 0 CHECK (work_epoch >= 0),
    work_expires_at timestamptz,
    attempts bigint NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at timestamptz NOT NULL,
    last_error text,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK ((work_owner IS NULL) = (work_expires_at IS NULL)),
    CHECK (
        (challenge_url IS NULL AND challenge_token IS NULL AND challenge_digest IS NULL AND presentation_reference IS NULL) OR
        (authorization_url IS NOT NULL AND challenge_url IS NOT NULL AND challenge_token IS NOT NULL AND octet_length(challenge_digest) = 32 AND presentation_reference IS NOT NULL)
    ),
    CHECK (
        (certificate_pem IS NULL AND not_before IS NULL AND not_after IS NULL AND renew_at IS NULL) OR
        (certificate_pem IS NOT NULL AND not_before IS NOT NULL AND not_after IS NOT NULL AND renew_at IS NOT NULL AND not_after > not_before)
    ),
    CHECK (updated_at >= created_at)
);
CREATE UNIQUE INDEX ingress_certificate_active_order ON control.ingress_certificate_orders(origin)
    WHERE state NOT IN ('complete','failed');
CREATE INDEX ingress_certificate_available_order ON control.ingress_certificate_orders(available_at,id)
    WHERE state NOT IN ('complete','failed');

-- preserve existing runtime writers, without granting schema ownership or DDL.
-- +goose StatementBegin
DO $$
DECLARE writer record;
BEGIN
    FOR writer IN SELECT DISTINCT acl.grantee FROM pg_class relation,
        LATERAL aclexplode(relation.relacl) acl
        WHERE relation.oid='control.relay_certificate_orders'::regclass
          AND acl.privilege_type='UPDATE' AND acl.grantee<>relation.relowner
    LOOP
        EXECUTE format('GRANT SELECT,INSERT,UPDATE ON control.ingress_certificates,control.ingress_certificate_orders TO %s',
            CASE WHEN writer.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(writer.grantee)) END);
    END LOOP;
END;
$$;
-- +goose StatementEnd
