-- +goose Up
-- retain old keys as old keys. only an explicit replacement may change their
-- algorithm; opening upgraded state must never reinterpret an Ed25519 seed.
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

-- key replacement uses the same protected append-only journal as provisioning.
-- retain every prior entry, including operations interrupted before upgrade.
CREATE TABLE publisher_provision_journal_new (
    server_origin TEXT NOT NULL REFERENCES server_profiles(origin) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('deployment', 'aws', 'signing_key')),
    binding_key TEXT NOT NULL CHECK (length(binding_key) BETWEEN 1 AND 1024),
    revision INTEGER NOT NULL CHECK (revision > 0),
    document_ciphertext BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (server_origin, kind, binding_key, revision)
) STRICT;
INSERT INTO publisher_provision_journal_new SELECT * FROM publisher_provision_journal;
DROP TABLE publisher_provision_journal;
ALTER TABLE publisher_provision_journal_new RENAME TO publisher_provision_journal;
