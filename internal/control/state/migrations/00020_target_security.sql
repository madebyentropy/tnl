-- +goose Up
SET LOCAL lock_timeout = '2s';

-- previous writers retain a compatible default and old prepared result shapes keep
-- their explicit columns. encrypted declarations and target trust stay intact.
ALTER TABLE control.services ADD COLUMN target_security jsonb NOT NULL DEFAULT '{}';

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION control.advance_service_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.service_revision := OLD.service_revision;
    IF (OLD.name,OLD.name_scope,OLD.placement_worktree_key,OLD.placement_worktree_label,
        OLD.protocol,OLD.tls_metadata,OLD.configuration_ciphertext,OLD.storage_key_id,
        OLD.trust_revision,OLD.visitor_revision,OLD.publisher_pool,OLD.ephemeral,OLD.expires_at,
        OLD.require_post_quantum,OLD.domain_id,OLD.certificate_hostname,OLD.certificate_scope,
        OLD.service_port,OLD.ingress_pool_id,OLD.public,OLD.enabled,OLD.deleted_at,OLD.run_alias_parent,OLD.target_security)
        IS DISTINCT FROM
       (NEW.name,NEW.name_scope,NEW.placement_worktree_key,NEW.placement_worktree_label,
        NEW.protocol,NEW.tls_metadata,NEW.configuration_ciphertext,NEW.storage_key_id,
        NEW.trust_revision,NEW.visitor_revision,NEW.publisher_pool,NEW.ephemeral,NEW.expires_at,
        NEW.require_post_quantum,NEW.domain_id,NEW.certificate_hostname,NEW.certificate_scope,
        NEW.service_port,NEW.ingress_pool_id,NEW.public,NEW.enabled,NEW.deleted_at,NEW.run_alias_parent,NEW.target_security) THEN
        NEW.service_revision := OLD.service_revision+1;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
