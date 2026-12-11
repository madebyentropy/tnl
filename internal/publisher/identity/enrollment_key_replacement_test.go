package identity

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"path/filepath"
	"testing"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestSDKEnrollmentSigningKeyUpgradeRecoversRemoteAndLocalFailures(t *testing.T) {
	ctx := t.Context()
	files, backend, selection, _ := enrollmentFixture()
	previous := backend.member
	data, err := json.Marshal(enrollmentRecord{Version: 1, Selection: selection, Member: &previous, PrivateKey: "lost-old-seed"})
	if err != nil {
		t.Fatal(err)
	}
	files.data = data
	root := filepath.Join(t.TempDir(), "state")
	open := func() (*clientstate.Database, *clientstate.Store) {
		t.Helper()
		db, err := clientstate.OpenWithOptions(ctx, root, clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
		if err != nil {
			t.Fatal(err)
		}
		store, err := db.Server(ctx, selection.ControlURL)
		if err != nil {
			t.Fatal(err)
		}
		return db, store
	}
	db, store := open()
	lost := errors.New("replacement committed but response was lost")
	control := &lostKeyReplacement{id: previous.PublisherIdentityId, team: previous.TeamId, old: previous.KeyId, current: previous.KeyId, lost: lost}
	if err := UpgradeEnrollmentSigningKey(ctx, store, control, files, selection.ControlURL, previous.TeamId, previous.PublisherIdentityId); !errors.Is(err, lost) || files.locked {
		t.Fatal("uncertain remote result lost its key or enrollment lock", err)
	}
	writeFailure := errors.New("could not commit the SDK enrollment record")
	files.failWrite = writeFailure
	if err := UpgradeEnrollmentSigningKey(ctx, store, control, files, selection.ControlURL, previous.TeamId, previous.PublisherIdentityId); !errors.Is(err, writeFailure) ||
		!bytes.Equal(files.data, data) || files.locked {
		t.Fatal("local failure changed the old record or lost its retry", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, store = open()
	defer db.Close()
	files.failWrite = nil
	for range 2 {
		if err := UpgradeEnrollmentSigningKey(ctx, store, control, files, selection.ControlURL, previous.TeamId, previous.PublisherIdentityId); err != nil {
			t.Fatal("restart could not recover the exact SDK identity", err)
		}
	}
	backend.member.KeyId = control.replacement
	backend.public = control.private.Public().(publisherproof.PublicKey)
	owner, err := OpenEnrolledIdentity(ctx, files, backend, selection, "")
	if err != nil || owner.Member != backend.member || !bytes.Equal(owner.Private, control.private) ||
		backend.enrolls != 0 || backend.verifies != 1 {
		t.Fatal("SDK reopen re-enrolled or changed the original member", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	clear(control.private)
}
