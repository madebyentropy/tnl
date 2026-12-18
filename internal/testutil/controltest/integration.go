package controltest

import (
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// exercise the real approval, registration and token paths after provider
// verification. each call to Publisher creates a separate task and signing key.
type Installation struct {
	state.Integration
	proof state.VerifiedInstallation
}

func PairHost(t *testing.T, d *state.Database, team, actor string) Installation {
	t.Helper()
	return pair(t, d, team, actor, state.IntegrationSpec{Name: "office", Provider: "host", Compute: "host"})
}

func PairECS(t *testing.T, d *state.Database, team, actor, region string) Installation {
	t.Helper()
	return pair(t, d, team, actor, state.IntegrationSpec{Name: "aws-production", Provider: "aws", Compute: "ecs", AccountID: "123456789012", Region: region})
}

func pair(t *testing.T, d *state.Database, team, actor string, spec state.IntegrationSpec) Installation {
	t.Helper()
	now := time.Now().UTC()
	proof := state.VerifiedInstallation{TeamID: team, IntegrationSpec: spec, ResourceID: team + "/" + spec.Name,
		RuntimeIdentity: "runtime/" + team + "/" + spec.Name, VerifiedAt: now, ApproveBefore: now.Add(time.Hour)}
	ref, err := d.RecordVerifiedInstallation(t.Context(), proof, now)
	if err != nil {
		t.Fatal(err)
	}
	i, err := d.ApproveIntegration(t.Context(), team, actor, ref, now)
	if err != nil || !i.Paired || !i.CanUse {
		t.Fatal("approve installation", err)
	}
	return Installation{i, proof}
}

func (i Installation) Publisher(t *testing.T, d *state.Database, project, environment string) state.PublisherAccess {
	t.Helper()
	access, _ := i.PublisherWithKey(t, d, project, environment)
	return access
}

func (i Installation) PublisherWithKey(t *testing.T, d *state.Database, project, environment string) (state.PublisherAccess, publisherproof.PrivateKey) {
	t.Helper()
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	process, err := opaqueid.New(opaqueid.RequestPrefix)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	member, err := d.RegisterIntegrationPublisher(t.Context(), state.VerifiedPublisher{
		IntegrationID: i.ID, ResourceID: i.proof.ResourceID, RuntimeIdentity: i.proof.RuntimeIdentity,
		Compute: i.Compute, ComputeID: process, PublicKey: public, VerifiedAt: now, ExpiresAt: now.Add(2 * time.Minute),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	const audience = "https://control.example/v1/publisher-token"
	for _, a := range member.Assignments {
		if a.Project != project || a.Name != environment {
			continue
		}
		proof, err := publisherproof.Sign(member.ID, member.KeyID, a.GrantID, audience, private, now)
		if err != nil {
			t.Fatal(err)
		}
		access, err := d.ExchangePublisherAssertion(t.Context(), member.ID, a.GrantID, audience, proof, "", now)
		if err != nil {
			t.Fatal(err)
		}
		return access, private
	}
	t.Fatalf("missing assignment for %s/%s", project, environment)
	return state.PublisherAccess{}, nil
}
