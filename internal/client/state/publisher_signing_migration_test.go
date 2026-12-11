package state

import (
	"bytes"
	"database/sql"
	"errors"
	"testing"

	"github.com/madebyentropy/tnl/internal/client/state/clientstatedb"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestPublisherSigningRejectsClassicalStateWithoutReinterpretingIt(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	db.SetMaxOpenConns(1)
	previous := clientMigrationFixture(t)
	delete(previous, "00004_publisher_signing_algorithm.sql")
	if err := migrateClientSQLite(t.Context(), db, previous, 3); err != nil {
		t.Fatal(err)
	}
	const server = "https://control.example.test"
	const document = `{"client_id":"saved-publisher","key_id":"saved-key","grant_id":"saved-grant"}`
	keyCiphertext := []byte("unchanged protected classical signing key")
	secretCiphertext := []byte("unchanged protected enrollment secret")
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO server_profiles(origin,created_at,last_used_at) VALUES(?,1,1)`, []any{server}},
		{`INSERT INTO publisher_identities(server_origin,identity_id,public_document_json,signing_key_ciphertext,updated_at)
			VALUES(?,'saved-publisher',?,?,1)`, []any{server, document, keyCiphertext}},
		{`INSERT INTO publisher_selections(server_origin,selection_kind,selection_key,identity_id,updated_at)
			VALUES(?,'project','saved-project','saved-publisher',1)`, []any{server}},
		{`INSERT INTO pending_publisher_enrollments(server_origin,enrollment_id,selection_kind,selection_key,
			public_key,signing_key_ciphertext,enrollment_secret_ciphertext,result_json,expires_at,updated_at)
			VALUES(?,'pending-enrollment','project','pending-project',?,?,?,?,999999999999999999,1)`,
			[]any{server, bytes.Repeat([]byte{7}, 32), keyCiphertext, secretCiphertext, document}},
	} {
		if _, err := db.ExecContext(t.Context(), statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateClientSQLite(t.Context(), db, clientMigrationFixture(t), schemaVersion); err != nil {
		t.Fatal(err)
	}
	q := clientstatedb.New(db)
	saved, err := q.GetPublisherIdentity(t.Context(), clientstatedb.GetPublisherIdentityParams{ServerOrigin: server, IdentityID: "saved-publisher"})
	if err != nil || saved.SigningAlgorithm != "Ed25519" || saved.PublicDocumentJson != document || !bytes.Equal(saved.SigningKeyCiphertext, keyCiphertext) {
		t.Fatal("upgrade replaced the saved identity, grant, algorithm or ciphertext", err)
	}
	pending, err := q.GetPendingPublisherEnrollment(t.Context(), clientstatedb.GetPendingPublisherEnrollmentParams{ServerOrigin: server, EnrollmentID: "pending-enrollment"})
	if err != nil || pending.SigningAlgorithm != "Ed25519" || !bytes.Equal(pending.PublicKey, bytes.Repeat([]byte{7}, 32)) ||
		!bytes.Equal(pending.SigningKeyCiphertext, keyCiphertext) || !bytes.Equal(pending.EnrollmentSecretCiphertext, secretCiphertext) || pending.ResultJson.String != document {
		t.Fatal("upgrade discarded or converted an interrupted classical enrollment", err)
	}
	var selected string
	if err := db.QueryRowContext(t.Context(), `SELECT identity_id FROM publisher_selections WHERE selection_key='saved-project'`).Scan(&selected); err != nil || selected != saved.IdentityID {
		t.Fatal("upgrade lost the saved selection", err)
	}
	// no protector is installed: the algorithm fence must reject the record
	// before opening any old secret or importing a same-length classical seed.
	store := &Store{}
	if value, found, err := store.openPublisherIdentity(t.Context(), saved, nil); !found || !errors.Is(err, ErrPublisherCredentialUnsupported) || value.SigningKey != nil {
		t.Fatal("classical state reached the signing path", err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE pending_publisher_enrollments SET signing_algorithm='ML-DSA-65' WHERE enrollment_id='pending-enrollment'`); err == nil {
		t.Fatal("classical public key was relabeled as ML-DSA")
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE pending_publisher_enrollments SET public_key=?,signing_algorithm='ML-DSA-65' WHERE enrollment_id='pending-enrollment'`, make([]byte, publisherproof.PublicKeySize)); err != nil {
		t.Fatal("upgraded schema cannot retain explicit ML-DSA public keys", err)
	}
}
