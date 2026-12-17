-- +goose Up
SET LOCAL lock_timeout = '5s';

-- keep the previous serving pool's prepared service_runs row shape intact.
-- withdrawal is final for one run. closing or replacing it never withdraws
-- another run of the same service.
CREATE TABLE control.service_run_withdrawals (
    service_run_id text PRIMARY KEY REFERENCES control.service_runs(id) ON DELETE CASCADE,
    withdrawn_at timestamptz NOT NULL,
    drain_until timestamptz NOT NULL
);

-- +goose StatementBegin
DO $$
DECLARE writer record;
BEGIN
    FOR writer IN SELECT DISTINCT acl.grantee FROM pg_class relation,
        LATERAL aclexplode(relation.relacl) acl
        WHERE relation.oid='control.service_runs'::regclass
          AND acl.privilege_type='UPDATE' AND acl.grantee<>relation.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON control.service_run_withdrawals FROM %s',
            CASE WHEN writer.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(writer.grantee)) END);
        EXECUTE format('GRANT SELECT,INSERT ON control.service_run_withdrawals TO %s',
            CASE WHEN writer.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(writer.grantee)) END);
    END LOOP;
END;
$$;
-- +goose StatementEnd
