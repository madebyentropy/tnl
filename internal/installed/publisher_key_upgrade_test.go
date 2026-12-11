package installed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"testing"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/publisher/identity/credentialfile"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

type installedKeyReplacement struct {
	publisher, team, previous, key string
	private                        []byte
	calls                          int
	lost                           error
}

func (c *installedKeyReplacement) ReplacePublisherSigningKey(_ context.Context, team, publisher, previous, key string, private publisherproof.PrivateKey) error {
	if publisher != c.publisher || team != c.team || previous != c.previous {
		return ErrScope
	}
	if c.calls == 0 {
		c.key, c.private = key, bytes.Clone(private)
	} else if c.key != key || !bytes.Equal(c.private, private) {
		return errors.New("replacement retry changed its seed")
	}
	c.calls++
	if c.calls == 1 {
		return c.lost
	}
	return nil
}

func TestInstalledDeploymentSigningKeyUpgradePreservesStoppedJobAndReplica(t *testing.T) {
	ctx := t.Context()
	options := testOptions(t)
	options.User = true
	registry, err := Open(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	job, _, private := kindFixture(t, KindDeployment)
	job, err = registry.InstallDeployment(ctx, job, *job.DeploymentMember, private)
	if err != nil {
		t.Fatal(err)
	}
	member, _, profile, err := registry.DeploymentIdentity(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	value, err := credentialfile.NewDeployment(job.Server, job.DeploymentInstance, member, private)
	if err != nil {
		t.Fatal(err)
	}
	root, err := clientstate.OpenPrivateDirectory(profile.IdentityDirectory())
	if err != nil {
		t.Fatal(err)
	}
	directory, err := root.Scoped(job.Server)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(credentialfile.DeploymentSelection(member.ProjectKey, member.DeploymentId, job.DeploymentInstance) + ":" + member.PublisherIdentityId))
	value.Version, value.Algorithm, value.PrivateKey = 1, "Ed25519", "lost-old-secret"
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.Write("deployment-"+hex.EncodeToString(digest[:])+".json", data); err != nil {
		t.Fatal(err)
	}
	lost := errors.New("committed replacement reply lost")
	control := &installedKeyReplacement{publisher: member.PublisherIdentityId, team: member.TeamId, previous: member.KeyId, lost: lost}
	if _, err := registry.UpgradePublisherSigningKey(ctx, job.ID, job.PublisherIdentityID, job.Server, member.TeamId, control); !errors.Is(err, ErrScope) || control.calls != 0 {
		t.Fatal("running job entered key replacement", err)
	}
	if err := registry.Stop(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	job, err = registry.ResolveJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.status(ctx, job.ID, job.Revision, Status{State: JobStopped}); err != nil {
		t.Fatal(err)
	}
	before := job
	if _, err := registry.UpgradePublisherSigningKey(ctx, job.ID, job.PublisherIdentityID, job.Server, member.TeamId, control); !errors.Is(err, lost) {
		t.Fatal("lost response did not leave a retryable replacement", err)
	}
	if err := registry.Close(); err != nil {
		t.Fatal(err)
	}
	registry, err = Open(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	for range 2 {
		updated, err := registry.UpgradePublisherSigningKey(ctx, job.ID, job.PublisherIdentityID, job.Server, member.TeamId, control)
		if err != nil {
			t.Fatal("restart could not repair installed key metadata", err)
		}
		if updated.ID != before.ID || updated.Enabled || updated.PublisherIdentityID != before.PublisherIdentityID ||
			updated.DeploymentMember.DeploymentId != member.DeploymentId || updated.DeploymentMember.KeyId != control.key ||
			updated.DeploymentInstance != before.DeploymentInstance {
			t.Fatal("key replacement changed the job or replica identity")
		}
		actual, key, _, err := registry.DeploymentIdentity(ctx, updated)
		if err != nil || actual != *updated.DeploymentMember || !bytes.Equal(key, control.private) {
			t.Fatal("installed job and retained identity diverged", err)
		}
		clear(key)
	}
	clear(control.private)
}
