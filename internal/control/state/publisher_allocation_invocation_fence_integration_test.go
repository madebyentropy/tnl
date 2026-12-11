package state

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherAllocationInvocationFenceKeepsSiblingRenewal(t *testing.T) {
	f := newServicePublicationFixture(t)
	d := f.database
	actor := serviceTestAuthority{TeamID: f.service.TeamID, ActingIdentityID: f.actor(t), DomainID: f.service.DomainID}
	enrollment := publisherEnrollment(t, d, actor, PublisherScope{Kind: "namespace", TeamID: actor.TeamID, DomainID: actor.DomainID}, f.now)
	public, _, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := d.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, f.now)
	if err != nil {
		t.Fatal(err)
	}
	deadline := f.now.Add(time.Hour)
	request := AllocateServiceRequest{Invocation: mustOpaqueID(t, opaqueid.InvocationPrefix), Configuration: ProjectServiceConfiguration{Target: "localhost:3000"}, ExpiresAt: &deadline}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if err := lockCommonOperation(ctx, gate, "service-allocation", publisher.ID, publisher.GrantID, request.Invocation); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 2)
	results := make(chan ServiceRecord, 2)
	for range 2 {
		workers.Go(func() {
			service, err := d.AllocatePublisherService(ctx, publisher, request, f.now)
			results <- service
			done <- err
		})
	}
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
	progress := make(chan error, 1)
	workers.Go(func() {
		_, err := d.HeartbeatServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, f.now.Add(time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
		progress <- err
	})
	// another exact retry may queue behind the first waiter. require this
	// renewal to finish while the invocation gate is still held.
	if err := awaitIntegrationResult(t, ctx, progress); err != nil {
		t.Fatal("an exact allocation retry prevented another publisher's renewal", err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := awaitIntegrationResult(t, ctx, done); err != nil {
			t.Fatal(err)
		}
	}
	first, second := <-results, <-results
	if first.ID != second.ID || first.ExpiresAt == nil || !first.ExpiresAt.Equal(*allocationDeadline(&deadline)) {
		t.Fatal("duplicate allocation changed its service or original fixed expiry")
	}
	request.Configuration.Target = "other.internal:3000"
	if _, err := d.AllocatePublisherService(ctx, publisher, request, f.now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("an invocation retry changed its protected intent", err)
	}
	deletion, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, deletion)
	if err := lockCommonOperation(ctx, deletion, "service-allocation", publisher.ID, publisher.GrantID, request.Invocation); err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	workers.Go(func() { deleted <- d.DeletePublisherService(ctx, publisher, first.ID, f.now) })
	pid := waitForPostgresBlock(t, ctx, d, int32(deletion.Conn().PgConn().PID()), deleted)
	progress = make(chan error, 1)
	workers.Go(func() {
		_, err := d.HeartbeatServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, f.now.Add(2*time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
		progress <- err
	})
	if blocked := observePublisherVisitorPolicyProgress(t, ctx, d, pid, progress); blocked != "" {
		t.Fatal("allocation deletion queued an unrelated publisher", blocked)
	}
	if err := deletion.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, deleted); err != nil {
		t.Fatal(err)
	}
	request.Configuration.Target = "localhost:3000"
	if _, err := d.AllocatePublisherService(ctx, publisher, request, f.now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("deleted invocation was allocated a second service", err)
	}
}
