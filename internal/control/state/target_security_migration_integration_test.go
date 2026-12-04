package state

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

func TestIntegrationTargetSecurityMigrationPreservesDataAndPreparedRuntime(t *testing.T) {
	for _, prior := range []int64{1, 16, 19} {
		t.Run(fmt.Sprintf("from-v%d", prior), func(t *testing.T) {
			_, direct, runtime, previous := publisherHistoryMigrationFixture(t, prior)
			ctx := t.Context()
			connection, err := previous.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Release()
			const insert = `INSERT INTO control.services
				(id,team_id,name,name_scope,created_by_identity_id,idempotency_key,request_digest,
				 configuration_ciphertext,storage_key_id,created_at,updated_at)
				VALUES($1,'old-team',$2,'target-migration','old-actor',$2,sha256(convert_to($2,'UTF8')),
				 $3,'old-key',$4,$4) RETURNING trust_revision`
			const read = `SELECT protocol,tls_metadata,trust_revision,require_post_quantum,configuration_ciphertext,request_digest
				FROM control.services WHERE id=$1`
			for _, statement := range []struct{ name, query string }{{"old_target_insert", insert}, {"old_target_read", read}} {
				if _, err := connection.Conn().Prepare(ctx, statement.name, statement.query); err != nil {
					t.Fatal(err)
				}
			}
			id := mustOpaqueID(t, opaqueid.ServicePrefix)
			sealed, now := []byte("old protected target declaration"), time.Now().UTC().Truncate(time.Second)
			var revision int64
			if err := connection.QueryRow(ctx, "old_target_insert", id, "before", sealed, now).Scan(&revision); err != nil {
				t.Fatal(err)
			}
			before := publisherHistoryMigrationSnapshot(t, previous)
			var rowBefore string
			if err := connection.QueryRow(ctx, `SELECT to_jsonb(service)::text FROM control.services service WHERE id=$1`, id).Scan(&rowBefore); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(ctx, direct); err != nil {
				t.Fatal(err)
			}
			var rowAfter string
			if err := connection.QueryRow(ctx, `SELECT (to_jsonb(service)-'target_security')::text FROM control.services service WHERE id=$1`, id).Scan(&rowAfter); err != nil || rowAfter != rowBefore {
				t.Fatal("migration changed old service data", err)
			}
			var protocol string
			var tls, retained, digest []byte
			var required bool
			if err := connection.QueryRow(ctx, "old_target_read", id).Scan(&protocol, &tls, &revision, &required, &retained, &digest); err != nil ||
				!bytes.Equal(retained, sealed) || protocol != "tcp" || revision != 1 {
				t.Fatal("old prepared read lost its trust or protected declaration", err)
			}
			afterID := mustOpaqueID(t, opaqueid.ServicePrefix)
			if err := connection.QueryRow(ctx, "old_target_insert", afterID, "after", sealed, now).Scan(&revision); err != nil {
				t.Fatal("old prepared writer failed on the new schema", err)
			}
			var ready bool
			if err := connection.QueryRow(ctx, schemaLayoutQuery).Scan(&ready); err != nil || !ready {
				t.Fatal("migration broke previous serving readiness", err)
			}
			if publisherHistoryMigrationSnapshot(t, previous) != before {
				t.Fatal("migration changed old identities or credentials")
			}
			d, err := Open(ctx, runtime, testStorageKey, "", naming.ManagedURLModeGenerated)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			record, err := controlstatedb.New(d.pool).GetService(ctx, afterID)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := checkedServiceMetadata(record)
			if err != nil || metadata.TargetSecurity != (config.TargetSecurity{}) {
				t.Fatal("old insert did not receive the strict target default", err)
			}
			if _, err := d.pool.Exec(ctx, `UPDATE control.services SET target_security='{"allow_classical_tls":true}' WHERE id=$1`, afterID); err != nil {
				t.Fatal("runtime role cannot save the explicit target exception", err)
			}
			changed, err := controlstatedb.New(d.pool).GetService(ctx, afterID)
			if err != nil || changed.ServiceRevision != record.ServiceRevision+1 {
				t.Fatal("target policy edit did not advance the saved-service revision", err)
			}
			metadata, err = checkedServiceMetadata(changed)
			if err != nil || metadata.TargetSecurity != (config.TargetSecurity{AllowClassicalTLS: true}) {
				t.Fatal("runtime role could not read the approved exception", err)
			}
			if _, err := connection.Exec(ctx, `UPDATE control.services SET updated_at=$2 WHERE id=$1`, afterID, now.Add(time.Second)); err != nil {
				t.Fatal("previous writer cannot update a service with a new policy", err)
			}
			retainedPolicy, err := controlstatedb.New(d.pool).GetService(ctx, afterID)
			if err != nil || !bytes.Equal(retainedPolicy.TargetSecurity, changed.TargetSecurity) {
				t.Fatal("previous writer erased the approved exception", err)
			}
			var excess bool
			if err := d.pool.QueryRow(ctx, `SELECT has_schema_privilege(current_user,'control','CREATE')`).Scan(&excess); err != nil || excess {
				t.Fatal("migration broadened runtime authority", excess, err)
			}
			if err := d.Readiness(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
