package setup

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"testing"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/publisher/identity/credentialfile"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestProvisioningJournalResumesOnlyExplicitlyReplacedSigningIdentity(t *testing.T) {
	store, control := setupFixture(t)
	ctx := t.Context()
	old := control.member
	operation, err := opaqueid.New(opaqueid.IdempotencyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	previous := journal{Scope: control.scope, Key: bytes.Repeat([]byte{9}, 64), Member: &old,
		Services: []string{"api", "db"}, RequestKey: operation, Enrollment: "old-private-bootstrap"}
	selection := credentialfile.DeploymentSelection(control.scope.Project, control.scope.DeploymentID, control.scope.Instance)
	revision := int64(0)
	if err := save(ctx, store, selection, &revision, previous); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(ctx, store, control, control, control.scope, previous.Services); !errors.Is(err, clientstate.ErrPublisherKeyReplacementRequired) {
		t.Fatal("classical journal reinterpreted its key or enrolled again", err)
	}
	_, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	control.member.KeyId, err = opaqueid.New(opaqueid.PublisherIdentityKeyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	control.status.KeyId, control.public = control.member.KeyId, private.Public().(publisherproof.PublicKey)
	if err := store.ImportDeploymentIdentity(ctx, control.member, private, selection); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		value, err := Ensure(ctx, store, control, control, control.scope, previous.Services)
		if err != nil || value.Member != control.member || value.Algorithm != publisherproof.Algorithm ||
			control.createCalls != 0 || control.redeemCalls != 0 {
			t.Fatal("journal recovery changed identity or requested new authority", err)
		}
	}
	data, revision, err := store.PublisherProvision(ctx, "deployment", selection)
	defer clear(data)
	var current journal
	if err != nil || revision != 2 || json.Unmarshal(data, &current) != nil ||
		current.Algorithm != publisherproof.Algorithm || current.Enrollment != "" ||
		!bytes.Equal(current.Key, private) || current.Member == nil || *current.Member != control.member {
		t.Fatal("journal did not retain the explicit replacement and clear bootstrap authority", err)
	}
	clear(current.Key)
}
