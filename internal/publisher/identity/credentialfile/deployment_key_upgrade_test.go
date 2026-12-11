package credentialfile

import (
	json "encoding/json/v2"
	"path/filepath"
	"testing"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestRetainedDeploymentKeyUpgradeRepairsInterruptedWrites(t *testing.T) {
	for _, stage := range []string{"before-secret", "after-secret", "after-pin", "retired"} {
		t.Run(stage, func(t *testing.T) {
			ctx := t.Context()
			value := deploymentFixture(t)
			db, err := clientstate.OpenWithOptions(ctx, filepath.Join(t.TempDir(), "state"), clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			profile, err := db.Server(ctx, value.ControlURL)
			if err != nil {
				t.Fatal(err)
			}
			if err := RetainDeployment(ctx, profile, value); err != nil {
				t.Fatal(err)
			}
			if stage == "retired" {
				if err := RetireDeployment(ctx, profile, value); err != nil {
					t.Fatal(err)
				}
			}
			old := value.Member
			directory, err := deploymentStateDirectory(profile, value.ControlURL)
			if err != nil {
				t.Fatal(err)
			}
			ref := deploymentReference{Member: old, Instance: value.Instance}
			legacy := value
			legacy.Version, legacy.Algorithm, legacy.PrivateKey = 1, "Ed25519", "unreadable-old-private-key"
			data, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			if err := directory.Write(deploymentStateName(ref), data); err != nil {
				t.Fatal(err)
			}
			if _, found, err := SavedDeployment(profile, value.ControlURL, old.ProjectKey, old.DeploymentId, value.Instance); err == nil || !found {
				t.Fatal("routine retained read accepted a classical identity", err)
			}
			source, err := RetainedKeyUpgradeSource(profile, value.ControlURL, old, value.Instance)
			if err != nil || source.Identity.Algorithm != "Ed25519" {
				t.Fatal("explicit upgrade could not inspect the old public binding", err)
			}
			member := old
			member.KeyId, err = opaqueid.New(opaqueid.PublisherIdentityKeyPrefix)
			if err != nil {
				t.Fatal(err)
			}
			_, private, err := publisherproof.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			next, err := NewDeployment(value.ControlURL, value.Instance, member, private)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "after-secret" || stage == "after-pin" {
				data, err := json.Marshal(next)
				if err != nil {
					t.Fatal(err)
				}
				if err := directory.Write(deploymentStateName(ref), data); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "after-pin" {
				data, err := json.Marshal(deploymentPin{Version: 1, Reference: deploymentReference{Member: member, Instance: value.Instance}})
				if err != nil {
					t.Fatal(err)
				}
				if err := directory.Write(deploymentPinName(old.ProjectKey, old.DeploymentId, value.Instance), data); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if err := ReplaceRetainedDeploymentKey(ctx, profile, old, next); err != nil {
					t.Fatal("retry could not finish the exact replacement", err)
				}
				saved, found, err := SavedDeployment(profile, value.ControlURL, old.ProjectKey, old.DeploymentId, value.Instance)
				if err != nil || !found || !sameFileJSON(saved, next) {
					t.Fatal("replacement lost its immutable replica or seed", err)
				}
			}
			refs, err := deploymentReferences(directory)
			wantCount := 1
			if stage == "retired" {
				wantCount = 0
			}
			if err != nil || len(refs) != wantCount {
				t.Fatal("key upgrade reactivated or removed a catalog entry", err)
			}
		})
	}
}
