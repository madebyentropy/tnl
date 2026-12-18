package state

import (
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationDeploymentIdentityVerificationPreservesLease(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "deployment_verification")
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{"api": {Target: "api.internal:3000"}}}
	r = selectedProjectRequest(r, "production")
	host := pairPublicationHost(t, d, &r)
	applied, err := d.PushEnvironment(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	p := host.register(t, d, r, false)
	check := func(at time.Time, name string) PublisherAccess {
		t.Helper()
		proof, err := publisherproof.Sign(p.ID, p.KeyID, p.GrantID, publisherTestAudience, p.private, at)
		if err != nil {
			t.Fatal(err)
		}
		exchange := func() (PublisherAccess, error) {
			return d.ExchangePublisherAssertion(t.Context(), p.ID, p.GrantID, publisherTestAudience, proof, "", at)
		}
		access, err := exchange()
		if err != nil || access.ID != p.ID || access.KeyID != p.KeyID || access.GrantID != p.GrantID || access.Until.After(*p.ExpiresAt) {
			t.Fatal("assertion changed publisher identity or extended its lease", err)
		}
		if _, err := exchange(); !errors.Is(err, ErrPublisherIdentity) {
			t.Fatal("verification replay accepted", err)
		}
		env, err := d.AssignedEnvironment(t.Context(), access.Token, at)
		if err != nil || env.AssignmentID != applied.AssignmentID || env.Name != name || env.EnvironmentID != applied.Deployments[0].ID {
			t.Fatal("verification lost exact environment assignment", err)
		}
		return access
	}
	original := check(now, "production")
	if _, err := d.RenameDeployment(t.Context(), r.TeamID, r.ProjectKey, "production", "live", r.ActorID, applied.Revision, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	check(now.Add(time.Second), "live")
	if env, err := d.AssignedEnvironment(t.Context(), original.Token, now.Add(time.Second)); err != nil || env.Name != "live" || env.AssignmentID != applied.AssignmentID {
		t.Fatal("renamed identity verification invalidated the current lease", err)
	}
	if _, err := d.AssignedEnvironment(t.Context(), original.Token, *p.ExpiresAt); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("assertion extended the process deadline", err)
	}
}
