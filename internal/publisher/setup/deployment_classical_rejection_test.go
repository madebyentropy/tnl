package setup

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"testing"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/publisher/identity/credentialfile"
)

func TestProvisioningJournalRejectsClassicalCredentials(t *testing.T) {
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
	for range 2 {
		_, err := Ensure(ctx, store, control, control, control.scope, previous.Services)
		if !errors.Is(err, clientstate.ErrPublisherCredentialUnsupported) ||
			control.createCalls != 0 || control.redeemCalls != 0 {
			t.Fatal("classical journal reinterpreted its key or enrolled again", err)
		}
	}
	data, revision, err := store.PublisherProvision(ctx, "deployment", selection)
	defer clear(data)
	var current journal
	if err != nil || revision != 1 || json.Unmarshal(data, &current) != nil ||
		current.Algorithm != "" || current.Enrollment != previous.Enrollment ||
		!bytes.Equal(current.Key, previous.Key) || current.Member == nil || *current.Member != old {
		t.Fatal("rejected classical journal was modified", err)
	}
	clear(current.Key)
}
