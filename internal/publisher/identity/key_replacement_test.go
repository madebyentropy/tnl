package identity

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/publisher/identity/credentialfile"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
)

type lostKeyReplacement struct {
	id, team, old, current, replacement string
	private                             publisherproof.PrivateKey
	calls                               int
	lost                                error
}

func TestPortableSigningKeyUpgradeNeedsNoOldPrivateKeyOrSavedState(t *testing.T) {
	for _, deployment := range []bool{false, true} {
		t.Run(map[bool]string{false: "publisher", true: "deployment"}[deployment], func(t *testing.T) {
			ctx := t.Context()
			id := func(prefix string) string {
				t.Helper()
				value, err := opaqueid.New(prefix)
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
			publisher, old, team := id(opaqueid.PublisherIdentityPrefix), id(opaqueid.PublisherIdentityKeyPrefix), id(opaqueid.TeamPrefix)
			wire := map[string]any{"version": 1, "control_url": "https://control.example.test", "private_key": "lost-old-key"}
			if deployment {
				wire["instance"] = "replica-a"
				wire["member"] = map[string]string{"team_id": team, "publisher_identity_id": publisher, "key_id": old,
					"project_key": "shop", "deployment_id": id("dpl_"), "deployment_name": "production"}
			} else {
				wire["team_id"], wire["publisher_identity_id"], wire["key_id"] = team, publisher, old
				wire["grant_id"], wire["kind"], wire["service_id"] = id(opaqueid.PublisherGrantPrefix), "service", id(opaqueid.ServicePrefix)
			}
			data, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			source, err := credentialfile.ParseKeyUpgradeSource(data)
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(t.TempDir(), "state")
			open := func() (*clientstate.Database, *clientstate.Store) {
				t.Helper()
				db, err := clientstate.OpenWithOptions(ctx, root, clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
				if err != nil {
					t.Fatal(err)
				}
				store, err := db.Server(ctx, source.Server)
				if err != nil {
					t.Fatal(err)
				}
				return db, store
			}
			db, store := open()
			lost := errors.New("replacement committed but reply lost")
			control := &lostKeyReplacement{id: publisher, team: team, old: old, current: old, lost: lost}
			if _, err := UpgradeSigningKey(ctx, store, control, team, publisher, &source.Identity); !errors.Is(err, lost) {
				t.Fatal("first attempt did not preserve its uncertain outcome", err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, store = open()
			defer db.Close()
			output := filepath.Join(t.TempDir(), "replacement.json")
			for range 2 {
				replacement, err := UpgradeSigningKey(ctx, store, control, team, publisher, &source.Identity)
				if err != nil {
					t.Fatal("restart could not reuse the original replacement", err)
				}
				if err := source.ExportReplacement(output, replacement); err != nil {
					t.Fatal("export could not recover its exact file", err)
				}
				clear(replacement.SigningKey)
			}
			if deployment {
				current, err := credentialfile.ReadDeployment(output)
				if err != nil || current.Member.PublisherIdentityId != publisher || current.Member.KeyId != control.replacement {
					t.Fatal("deployment export lost its original member", err)
				}
			} else {
				current, err := credentialfile.Read(output)
				if err != nil || current.PublisherIdentityID != publisher || current.KeyID != control.replacement {
					t.Fatal("portable export lost its original grant", err)
				}
			}
			clear(control.private)
		})
	}
}

func (c *lostKeyReplacement) ReplacePublisherSigningKey(_ context.Context, team, id, old, key string, private publisherproof.PrivateKey) error {
	if team != c.team || id != c.id || old != c.old || key == old || len(private) != publisherproof.PrivateKeySize {
		return ErrScope
	}
	if c.calls == 0 {
		c.replacement, c.private = key, bytes.Clone(private)
	} else if key != c.replacement || !bytes.Equal(private, c.private) {
		return errors.New("retry generated another replacement key")
	}
	c.calls++
	if c.current != old && c.current != key {
		return ErrScope
	}
	c.current = key
	if c.calls == 1 {
		return c.lost
	}
	return nil
}

func TestClassicalSigningKeyUpgradeRecoversLostReplyAfterRestart(t *testing.T) {
	for _, failLocalCommit := range []bool{false, true} {
		t.Run(map[bool]string{false: "lost response", true: "local commit failure"}[failLocalCommit], func(t *testing.T) {
			ctx := t.Context()
			root := filepath.Join(t.TempDir(), "state")
			open := func() (*clientstate.Database, *clientstate.Store) {
				t.Helper()
				d, err := clientstate.OpenWithOptions(ctx, root, clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
				if err != nil {
					t.Fatal(err)
				}
				s, err := d.Server(ctx, "https://control.example.test")
				if err != nil {
					t.Fatal(err)
				}
				return d, s
			}
			id := func(prefix string) string {
				t.Helper()
				id, err := opaqueid.New(prefix)
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			publisher, old, team, grant, service := id(opaqueid.PublisherIdentityPrefix), id(opaqueid.PublisherIdentityKeyPrefix), id(opaqueid.TeamPrefix), id(opaqueid.PublisherGrantPrefix), id(opaqueid.ServicePrefix)
			identity := authorityv1.PublisherEnrollmentResult{ClientId: publisher, KeyId: old, TeamId: team, GrantId: grant, Kind: "service", ServiceId: &service}
			document, err := json.Marshal(identity)
			if err != nil {
				t.Fatal(err)
			}
			d, s := open()
			if err := s.InstallPublisherIdentity(ctx, clientstate.PublisherIdentity{ID: publisher, PublicDocument: document, SigningKey: bytes.Repeat([]byte{7}, publisherproof.PrivateKeySize)}, clientstate.PublisherSelection{Kind: "project", Key: "saved-project"}); err != nil {
				t.Fatal(err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			// only open the fixture SQL connection while the state owner is
			// closed. closing an extra descriptor must not drop its posix locks.
			edit := func(query string, args ...any) {
				t.Helper()
				db, err := sql.Open("sqlite", filepath.Join(root, "v1.db"))
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := db.ExecContext(ctx, query, args...)
				if err := errors.Join(writeErr, db.Close()); err != nil {
					t.Fatal(err)
				}
			}
			edit(`UPDATE publisher_identities SET signing_algorithm='Ed25519',signing_key_ciphertext=? WHERE identity_id=?`, []byte("old ciphertext must never be opened"), publisher)
			if failLocalCommit {
				edit(`CREATE TRIGGER reject_key_replacement BEFORE UPDATE ON publisher_identities
					BEGIN SELECT RAISE(ABORT,'fixture local commit failure'); END`)
			}
			d, s = open()
			lost := errors.New("replacement committed but reply was lost")
			control := &lostKeyReplacement{id: publisher, team: team, old: old, current: old, lost: lost}
			if failLocalCommit {
				control.lost = nil
			}
			_, firstErr := UpgradeSavedSigningKey(ctx, s, control, team, publisher)
			if firstErr == nil || !failLocalCommit && !errors.Is(firstErr, lost) || control.calls != 1 {
				t.Fatal("injected failure did not retain its operation", firstErr)
			}
			if current, found, err := s.PublisherIdentityMetadata(ctx, publisher); err != nil || !found || current.Algorithm != "Ed25519" || !bytes.Equal(current.PublicDocument, document) {
				t.Fatal("failed upgrade changed the local identity or grant", err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if failLocalCommit {
				edit(`DROP TRIGGER reject_key_replacement`)
			}
			d, s = open()
			defer func() {
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			}()
			for range 2 {
				key, err := UpgradeSavedSigningKey(ctx, s, control, team, publisher)
				if err != nil || key != control.replacement {
					t.Fatal("restart could not recover the exact replacement", err)
				}
				saved, found, err := s.SelectedPublisherIdentity(ctx, "project", "saved-project")
				var current authorityv1.PublisherEnrollmentResult
				if err != nil || !found || json.Unmarshal(saved.PublicDocument, &current) != nil || !bytes.Equal(saved.SigningKey, control.private) {
					t.Fatal("upgrade lost its selection or replacement seed", err)
				}
				expected := identity
				expected.KeyId = key
				if current.ClientId != expected.ClientId || current.GrantId != expected.GrantId || current.TeamId != expected.TeamId ||
					current.KeyId != expected.KeyId || current.ServiceId == nil || *current.ServiceId != service || current.Kind != expected.Kind {
					t.Fatal("key upgrade replaced durable identity or permission")
				}
			}
			if _, err := UpgradeSavedSigningKey(ctx, s, control, id(opaqueid.TeamPrefix), publisher); !errors.Is(err, ErrScope) || control.calls != 3 {
				t.Fatal("upgrade crossed the selected team", err)
			}
			clear(control.private)
		})
	}
}
