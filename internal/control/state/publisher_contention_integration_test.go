package state

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPooledRunStartWaitIsRunScoped(t *testing.T) {
	f := newServicePublicationFixture(t)
	d, now := f.database, f.now
	metadata := f.service.ServiceMetadata
	metadata.PublisherPool = true
	var err error
	f.service, err = d.ConfigureService(t.Context(), f.service.ID, f.actor(t), metadata, nil, ServiceUpdateConditions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := publisherEnrollment(t, d, serviceTestAuthority{TeamID: f.service.TeamID, ActingIdentityID: f.actor(t)},
		PublisherScope{TeamID: f.service.TeamID, Kind: "service", ServiceID: f.service.ID}, now)
	public, _, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := d.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, now)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := d.PrepareServiceRun(t.Context(), f.service.ID, publisher, "parallel", now, ServiceRunRequest{Metadata: f.service.ServiceMetadata})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := controlstatedb.New(gate).LockServiceRun(ctx, controlstatedb.LockServiceRunParams{ID: prepared.RunID, ServiceID: f.service.ID}); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	workers.Go(func() {
		_, err := d.StartServiceRun(ctx, f.service.ID, prepared.RunID, prepared.RunNumber, publisher, now)
		done <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
	progress, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if _, err := d.StartServiceRun(progress, f.service.ID, f.run.RunID, f.run.RunNumber, f.publisher, now); err != nil {
		t.Fatal("a pooled run start blocked another publisher on the same service", err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, done); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationPublisherRuntimeWaitIsIdentityScoped(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "publisher_runtime_contention")
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{"api": {Target: "api.internal:3000"}}}
	r = selectedProjectRequest(r, "remote")
	host := pairPublicationHost(t, d, &r)
	saved, err := d.PushEnvironment(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	first, second := host.register(t, d, r, false), host.register(t, d, r, false)
	request := func(member publicationProcess) PublisherRuntimeRequest {
		t.Helper()
		request := PublisherRuntimeRequest{PublisherIdentityID: member.ID, ScopeID: member.GrantID,
			ProcessRunID: strings.Repeat("a", 32), Action: "start", Audience: "https://control.example/v1/publisher-runtime", Now: now}
		var err error
		request.Assertion, err = publisherproof.Sign(member.ID, member.KeyID,
			publisherproof.RuntimeScope(member.GrantID, request.Action, request.ProcessRunID, 0, ""), request.Audience, member.private, now)
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	firstRequest, secondRequest := request(first), request(second)
	access := publisherAccess(t, d, second.PublisherIdentity, second.private, "", now)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := controlstatedb.New(gate).LockPublisherIdentity(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	workers.Go(func() {
		_, err := d.PublisherRuntime(ctx, firstRequest)
		done <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
	progress, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	started, err := d.PublisherRuntime(progress, secondRequest)
	if err != nil || started.Epoch != 1 || started.LeaseExpiresAt == nil {
		t.Fatal("one publisher blocked another publisher's runtime", err)
	}
	env, err := d.AssignedEnvironment(progress, access.Token, now)
	if err != nil || len(env.Services) != 1 || env.AssignmentID != saved.AssignmentID {
		t.Fatal("one publisher blocked another publisher's assignments", err)
	}
	if _, err := d.GetServiceForPublisher(progress, env.Services[0].ServiceID, access.PublisherIdentity, now); err != nil {
		t.Fatal("one publisher blocked another publisher's binding check", err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, done); err != nil {
		t.Fatal(err)
	}
}
