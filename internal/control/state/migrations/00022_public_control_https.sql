-- +goose Up
SET LOCAL lock_timeout = '5s';

-- one exact control hostname, one current order. the installed pair and the
-- in-flight renewal commit together. neither is distributed to other roles.
CREATE TABLE control.public_control_certificates (
    hostname text PRIMARY KEY,
    order_id text NOT NULL UNIQUE,
    account_id text NOT NULL REFERENCES control.acme_accounts(id),
    ciphertext bytea NOT NULL,
    storage_key_id text NOT NULL,
    finished boolean NOT NULL DEFAULT false,
    available_at timestamptz NOT NULL,
    work_owner text,
    work_epoch bigint NOT NULL DEFAULT 0,
    work_expires_at timestamptz,
    CHECK ((work_owner IS NULL) = (work_expires_at IS NULL))
);

-- +goose StatementBegin
DO $$
DECLARE writer record;
BEGIN
    FOR writer IN SELECT DISTINCT acl.grantee FROM pg_class relation,
        LATERAL aclexplode(relation.relacl) acl
        WHERE relation.oid='control.relay_certificate_orders'::regclass
          AND acl.privilege_type='UPDATE' AND acl.grantee<>relation.relowner
    LOOP
        EXECUTE format('GRANT SELECT,INSERT,UPDATE ON control.public_control_certificates TO %s',
            CASE WHEN writer.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(writer.grantee)) END);
    END LOOP;
END;
$$;
-- +goose StatementEnd
