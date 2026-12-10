package state

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

func TestIntegrationPostQuantumDefaultMigrationPreservesPoliciesAndRuntimeOverlap(t *testing.T) {
	for _, prior := range []int64{1, 15, 18} {
		t.Run(fmt.Sprintf("from-v%d", prior), func(t *testing.T) {
			_, direct, runtime, previous := publisherHistoryMigrationFixture(t, prior)
			ctx := t.Context()
			connection, err := previous.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Release()
			const insert = `INSERT INTO control.services
				(id,team_id,name,name_scope,created_by_identity_id,idempotency_key,request_digest,created_at,updated_at)
				VALUES($1,'old-team',$2,'migration','old-actor',$2,sha256(convert_to($2,'UTF8')),$3,$3)
				RETURNING require_post_quantum`
			const read = `SELECT require_post_quantum,configuration_ciphertext,storage_key_id,request_digest
				FROM control.services WHERE id=$1`
			for _, statement := range []struct{ name, query string }{
				{"previous_pq_insert", insert}, {"previous_pq_read", read},
			} {
				if _, err := connection.Conn().Prepare(ctx, statement.name, statement.query); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC().Truncate(time.Second)
			id := mustOpaqueID(t, opaqueid.ServicePrefix)
			var required bool
			if err := connection.QueryRow(ctx, "previous_pq_insert", id, "before", now).Scan(&required); err != nil || required {
				t.Fatal("previous default was not classical", required, err)
			}
			// migration must not guess what an encrypted declaration permits.
			sealed := []byte("protected declaration retained byte-for-byte")
			if _, err := connection.Exec(ctx, `UPDATE control.services
				SET configuration_ciphertext=$2,storage_key_id='previous-key' WHERE id=$1`, id, sealed); err != nil {
				t.Fatal(err)
			}
			strictID := mustOpaqueID(t, opaqueid.ServicePrefix)
			if err := connection.QueryRow(ctx, "previous_pq_insert", strictID, "strict", now).Scan(&required); err != nil {
				t.Fatal(err)
			}
			if _, err := connection.Exec(ctx, `UPDATE control.services SET require_post_quantum=true WHERE id=$1`, strictID); err != nil {
				t.Fatal(err)
			}
			credentials := publisherHistoryMigrationSnapshot(t, previous)
			pid := connection.Conn().PgConn().PID()
			if err := Migrate(ctx, direct); err != nil {
				t.Fatal(err)
			}
			var key string
			var retained, digest []byte
			wantDigest := sha256.Sum256([]byte("before"))
			if err := connection.QueryRow(ctx, "previous_pq_read", id).Scan(&required, &retained, &key, &digest); err != nil ||
				required || !bytes.Equal(retained, sealed) || key != "previous-key" || !bytes.Equal(digest, wantDigest[:]) {
				t.Fatal("migration overwrote saved policy, declaration, or idempotency data", err)
			}
			if err := connection.QueryRow(ctx, `SELECT require_post_quantum FROM control.services WHERE id=$1`, strictID).Scan(&required); err != nil || !required {
				t.Fatal("migration cleared an existing strict requirement", err)
			}
			afterID := mustOpaqueID(t, opaqueid.ServicePrefix)
			if err := connection.QueryRow(ctx, "previous_pq_insert", afterID, "after", now).Scan(&required); err != nil || !required {
				t.Fatal("existing prepared writer did not receive the strict default", required, err)
			}
			if _, err := connection.Exec(ctx, `UPDATE control.services SET require_post_quantum=false WHERE id=$1`, afterID); err != nil {
				t.Fatal("migration prohibited an explicit classical exception", err)
			}
			var nullableKey *string
			if err := connection.QueryRow(ctx, "previous_pq_read", afterID).Scan(&required, &retained, &nullableKey, &digest); err != nil || required {
				t.Fatal("previous reader lost the explicit classical exception", err)
			}
			var ready bool
			if err := connection.QueryRow(ctx, schemaLayoutQuery).Scan(&ready); err != nil || !ready ||
				connection.Conn().PgConn().PID() != pid {
				t.Fatal("migration broke the previous serving pool", err)
			}
			if publisherHistoryMigrationSnapshot(t, previous) != credentials {
				t.Fatal("migration changed existing identities or credentials")
			}
			d, err := Open(ctx, runtime, testStorageKey, "", naming.ManagedURLModeGenerated)
			if err != nil {
				t.Fatal("runtime role could not reopen the migrated schema", err)
			}
			defer d.Close()
			if err := d.Readiness(ctx); err != nil {
				t.Fatal(err)
			}
			reopenedID := mustOpaqueID(t, opaqueid.ServicePrefix)
			if err := d.pool.QueryRow(ctx, insert, reopenedID, "reopened", now).Scan(&required); err != nil || !required {
				t.Fatal("reopened runtime writer lost the strict default", required, err)
			}
			if _, err := d.pool.Exec(ctx, `UPDATE control.services SET require_post_quantum=false WHERE id=$1`, reopenedID); err != nil {
				t.Fatal("reopened runtime writer lost explicit classical exceptions", err)
			}
			var excess bool
			if err := d.pool.QueryRow(ctx, `SELECT has_schema_privilege(current_user,'control','CREATE')`).Scan(&excess); err != nil || excess {
				t.Fatal("migration broadened runtime authority", excess, err)
			}
		})
	}
}
