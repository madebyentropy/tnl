-- +goose Up
SET LOCAL lock_timeout = '2s';

-- previous writers still install Ed25519 keys. the new serving path requires
-- ML-DSA-65; migration preserves every identity, grant, and historical key.
ALTER TABLE control.publisher_identity_keys
    ADD COLUMN signing_algorithm text NOT NULL DEFAULT 'Ed25519';
ALTER TABLE control.publisher_identity_keys
    DROP CONSTRAINT publisher_identity_keys_public_key_check;
ALTER TABLE control.publisher_identity_keys
    ADD CONSTRAINT publisher_identity_keys_algorithm_check
    CHECK ((signing_algorithm = 'Ed25519' AND octet_length(public_key) = 32)
        OR (signing_algorithm = 'ML-DSA-65' AND octet_length(public_key) = 1952)) NOT VALID;

-- membership retains its original enrollment key for exact redemption retries;
-- key_id selects the current signing key after an explicit owner replacement.
ALTER TABLE control.deployment_publisher_members
    ADD COLUMN signing_algorithm text NOT NULL DEFAULT 'Ed25519';
ALTER TABLE control.deployment_publisher_members
    DROP CONSTRAINT deployment_publisher_members_public_key_check;
ALTER TABLE control.deployment_publisher_members
    ADD CONSTRAINT deployment_publisher_members_algorithm_check
    CHECK ((signing_algorithm = 'Ed25519' AND octet_length(public_key) = 32)
        OR (signing_algorithm = 'ML-DSA-65' AND octet_length(public_key) = 1952)) NOT VALID;

-- retained pairs keep the original subject and key snapshot. previous writers
-- can still create classical pairs; registered-key verification is ML-DSA-only
-- in the new binary, so old snapshots cannot gain new serving authority.
ALTER TABLE control.connector_peer_pairs
    DROP CONSTRAINT connector_peer_pairs_owner_public_key_check;
ALTER TABLE control.connector_peer_pairs
    ADD CONSTRAINT connector_peer_pairs_owner_public_key_check
    CHECK (octet_length(owner_public_key) = 32
        OR (subject_kind = 'registered_key' AND octet_length(owner_public_key) = 1952)) NOT VALID;
