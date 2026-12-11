-- +goose Up
-- label existing keys so reads reject them without opening their secrets.
ALTER TABLE publisher_identities ADD COLUMN signing_algorithm TEXT NOT NULL DEFAULT 'Ed25519'
    CHECK (signing_algorithm IN ('Ed25519', 'ML-DSA-65'));

CREATE TABLE pending_publisher_enrollments_new (
    server_origin TEXT NOT NULL REFERENCES server_profiles(origin) ON DELETE CASCADE,
    enrollment_id TEXT NOT NULL,
    selection_kind TEXT NOT NULL CHECK (selection_kind IN ('namespace', 'project', 'job', 'explicit')),
    selection_key TEXT NOT NULL,
    public_key BLOB NOT NULL,
    signing_key_ciphertext BLOB NOT NULL,
    enrollment_secret_ciphertext BLOB,
    result_json TEXT CHECK (result_json IS NULL OR json_valid(result_json)),
    expires_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    signing_algorithm TEXT NOT NULL DEFAULT 'Ed25519',
    CHECK ((signing_algorithm = 'Ed25519' AND length(public_key) = 32)
        OR (signing_algorithm = 'ML-DSA-65' AND length(public_key) = 1952)),
    PRIMARY KEY (server_origin, enrollment_id),
    UNIQUE (server_origin, selection_kind, selection_key)
) STRICT;
INSERT INTO pending_publisher_enrollments_new
    (server_origin, enrollment_id, selection_kind, selection_key, public_key,
     signing_key_ciphertext, enrollment_secret_ciphertext, result_json, expires_at, updated_at)
SELECT server_origin, enrollment_id, selection_kind, selection_key, public_key,
    signing_key_ciphertext, enrollment_secret_ciphertext, result_json, expires_at, updated_at
FROM pending_publisher_enrollments;
DROP TABLE pending_publisher_enrollments;
ALTER TABLE pending_publisher_enrollments_new RENAME TO pending_publisher_enrollments;
