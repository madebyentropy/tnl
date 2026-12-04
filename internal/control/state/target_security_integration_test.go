package state

import (
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
)

func TestIntegrationTargetSecurityChangesFenceRunsWithoutChangingVisitorTLS(t *testing.T) {
	f := newServicePublicationFixture(t)
	ctx := t.Context()
	sibling := f.sibling(t, "unaffected-target", f.now)
	sibling.start(t, "unaffected-target", f.now)
	actor := f.actor(t)
	for _, security := range []config.TargetSecurity{
		{AllowPlaintext: true},
		{AllowClassicalTLS: true},
		{},
	} {
		old := f.run
		declaration, digest, err := f.database.GetServiceConfiguration(ctx, f.service.ID, actor)
		if err != nil || declaration == nil {
			t.Fatal("read saved declaration", err)
		}
		previous := f.service
		declaration.TargetSecurity = security
		metadata := previous.ServiceMetadata
		metadata.TargetSecurity = security
		at := f.now.Add(time.Second)
		updated, err := f.database.ConfigureService(ctx, previous.ID, actor, metadata, declaration,
			ServiceUpdateConditions{ConfigurationDigest: digest}, at)
		if err != nil || updated.TargetSecurity != security || updated.TrustRevision != previous.TrustRevision+1 ||
			updated.EndpointRevision != previous.EndpointRevision || updated.RequirePostQuantum != previous.RequirePostQuantum {
			t.Fatal("target exception changed visitor policy, endpoint, or the wrong trust revision", updated, err)
		}
		if _, err := f.database.HeartbeatServiceRun(ctx, old.ServiceID, old.RunID, old.Token, at,
			ServiceRunHealth{Healthy: true, StreamCapacity: 64}); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("target policy change left the previous run current", err)
		}
		if _, err := f.database.HeartbeatServiceRun(ctx, sibling.run.ServiceID, sibling.run.RunID, sibling.run.Token, at,
			ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil {
			t.Fatal("target policy change closed a sibling run", err)
		}
		saved, _, err := f.database.GetServiceConfiguration(ctx, previous.ID, actor)
		if err != nil || saved.TargetSecurity != security || saved.RequirePostQuantum != nil {
			t.Fatal("target policy did not retain its declaration or overwrote omitted visitor policy", err)
		}
		f.service = updated
		stale := updated.ServiceMetadata
		stale.TargetSecurity = previous.TargetSecurity
		if _, err := f.database.PrepareServiceRun(ctx, updated.ID, f.publisher, "stale-target-security-"+securityName(security), at,
			ServiceRunRequest{Metadata: stale}); !errors.Is(err, ErrServiceConflict) {
			t.Fatal("current revision admitted a contradictory target policy", err)
		}
		f.start(t, "target-security-"+securityName(security), at)
		if f.run.RunNumber != old.RunNumber+1 || f.prepared.RequirePostQuantum != previous.RequirePostQuantum {
			t.Fatal("replacement lost its run number or independent visitor requirement")
		}
		unchanged, err := f.database.ConfigureService(ctx, updated.ID, actor, updated.ServiceMetadata, nil, ServiceUpdateConditions{}, at)
		if err != nil || unchanged.TrustRevision != updated.TrustRevision {
			t.Fatal("metadata observation changed target policy", err)
		}
		if _, err := f.database.HeartbeatServiceRun(ctx, f.run.ServiceID, f.run.RunID, f.run.Token, at,
			ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil {
			t.Fatal("unchanged target policy closed the replacement run", err)
		}
	}
}

func securityName(security config.TargetSecurity) string {
	if security.AllowPlaintext {
		return "plaintext"
	}
	if security.AllowClassicalTLS {
		return "classical"
	}
	return "strict"
}
