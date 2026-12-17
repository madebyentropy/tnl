-- +goose Up
SET LOCAL lock_timeout = '5s';

-- the approved launcher identity stays immutable. older installations only
-- supplied a launcher when enabled, so a nonempty ARN still permits startup.
ALTER TABLE control.integration_installations
    ADD COLUMN launcher_enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN launcher_observed_at timestamptz;

-- +goose StatementBegin
DO $$
DECLARE
    writer record;
    grantee_name text;
BEGIN
    FOR writer IN SELECT DISTINCT acl.grantee FROM pg_class relation,
        LATERAL aclexplode(relation.relacl) acl
        WHERE relation.oid='control.integration_installations'::regclass
          AND acl.privilege_type='INSERT' AND acl.grantee<>relation.relowner
    LOOP
        grantee_name := CASE WHEN writer.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(writer.grantee)) END;
        EXECUTE format('GRANT UPDATE(launcher_enabled,launcher_observed_at) ON control.integration_installations TO %s',grantee_name);
    END LOOP;
END;
$$;
-- +goose StatementEnd
