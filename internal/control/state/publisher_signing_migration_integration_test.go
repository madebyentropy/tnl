package state

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherSigningMigrationPreservesPreviousRuntime(t *testing.T) {
	for _, prior := range []int64{1, 14, 20} {
		t.Run(fmt.Sprintf("from-v%d", prior), func(t *testing.T) {
			owner, direct, runtime, previous := publisherHistoryMigrationFixture(t, prior)
			ctx := t.Context()
			now := time.Now().UTC()
			seed := seedCommonOperationMigration(t, ctx, owner, now)
			originalKeyID := seed.publisher.KeyID
			connection, err := previous.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Release()
			const read = `SELECT public_key,revision FROM control.publisher_identity_keys WHERE id=$1`
			const insert = `INSERT INTO control.publisher_identity_keys
				(id,publisher_identity_id,public_key,revision,created_at,retired_at) VALUES($1,$2,$3,$4,$5,$5) RETURNING public_key`
			if _, err := connection.Conn().Prepare(ctx, "previous_signing_read", read); err != nil {
				t.Fatal(err)
			}
			if _, err := connection.Conn().Prepare(ctx, "previous_signing_insert", insert); err != nil {
				t.Fatal(err)
			}
			check := func() {
				t.Helper()
				var public []byte
				var revision int64
				if err := connection.QueryRow(ctx, "previous_signing_read", originalKeyID).Scan(&public, &revision); err != nil ||
					revision != 1 || !bytes.Equal(public, seed.private.Public().(ed25519.PublicKey)) {
					t.Fatal("old prepared publisher read changed", revision, err)
				}
			}
			check()
			if err := Migrate(ctx, direct); err != nil {
				t.Fatal(err)
			}
			check()
			var inserted []byte
			keyID := mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix)
			if err := connection.QueryRow(ctx, "previous_signing_insert", keyID, seed.publisher.ID,
				seed.private.Public().(ed25519.PublicKey), 10, now).Scan(&inserted); err != nil || len(inserted) != ed25519.PublicKeySize {
				t.Fatal("migration broke old prepared inserts", err)
			}
			d, err := Open(ctx, runtime, testStorageKey, "", naming.ManagedURLModeGenerated)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if err := d.Readiness(ctx); err != nil {
				t.Fatal(err)
			}
			var algorithm string
			if err := d.pool.QueryRow(ctx, `SELECT signing_algorithm FROM control.publisher_identity_keys WHERE id=$1`, keyID).Scan(&algorithm); err != nil || algorithm != "Ed25519" {
				t.Fatal("previous inserts lost their algorithm fence", algorithm, err)
			}
			// the same seed bytes must not turn a saved classical identity into
			// an ML-DSA identity without a human-authorized replacement.
			assertion, err := publisherproof.Sign(seed.publisher.ID, seed.publisher.KeyID, seed.publisher.GrantID,
				publisherTestAudience, publisherproof.PrivateKey(seed.private.Seed()), now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.ExchangePublisherAssertion(ctx, seed.publisher.ID, seed.publisher.GrantID, publisherTestAudience, assertion, "", now); err == nil {
				t.Fatal("classical row authenticated as ML-DSA")
			}
			public, private, err := publisherproof.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			request := ReplacePublisherSigningKeyRequest{
				TeamID: seed.team, EditorID: seed.actor, PublisherIdentityID: seed.publisher.ID,
				ExpectedKeyID: seed.publisher.KeyID, KeyID: mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix),
				PublicKey: public, Audience: "https://control.example/v1/publisher-identities/" + seed.publisher.ID + "/signing-key", Now: now,
			}
			request.Proof, err = publisherproof.Sign(seed.publisher.ID, request.KeyID, request.ExpectedKeyID, request.Audience, private, now)
			if err != nil {
				t.Fatal(err)
			}
			before := publisherReplacementAuthoritySnapshot(t, d, seed.publisher.ID)
			for range 2 {
				if err := d.ReplacePublisherSigningKey(ctx, request); err != nil {
					t.Fatal("runtime role could not replace or recover the signing key", err)
				}
			}
			if after := publisherReplacementAuthoritySnapshot(t, d, seed.publisher.ID); after != before {
				t.Fatal("replacement changed identities, grants, or services")
			}
			seed.publisher.KeyID = request.KeyID
			publisherAccess(t, d, seed.publisher, private, "", now)
			check()
			if _, err := connection.Exec(ctx, "previous_signing_insert", mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix),
				seed.publisher.ID, seed.private.Public().(ed25519.PublicKey), 11, now); err != nil {
				t.Fatal("replacement broke the previous writer", err)
			}
		})
	}
}

func publisherReplacementAuthoritySnapshot(t *testing.T, d *Database, publisher string) string {
	t.Helper()
	var snapshot string
	if err := d.pool.QueryRow(t.Context(), `SELECT jsonb_build_array(
		(SELECT to_jsonb(p) FROM control.publisher_identities p WHERE id=$1),
		(SELECT jsonb_agg(g ORDER BY id) FROM control.publisher_grants g WHERE publisher_identity_id=$1),
		(SELECT jsonb_agg(s ORDER BY id) FROM control.services s WHERE team_id=
			(SELECT team_id FROM control.publisher_identities WHERE id=$1)))::text`, publisher).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
