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

func TestIntegrationPublisherKeyRotationRetriesNewAllocationParent(t *testing.T) {
	f := newServicePublicationFixture(t)
	d := f.database
	actor := serviceTestAuthority{TeamID: f.service.TeamID, ActingIdentityID: f.actor(t), DomainID: f.service.DomainID}
	enrollment := publisherEnrollment(t, d, actor, PublisherScope{Kind: "namespace", TeamID: actor.TeamID, DomainID: actor.DomainID}, f.now)
	public, private, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := d.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, f.now)
	if err != nil {
		t.Fatal(err)
	}
	access := publisherAccess(t, d, publisher, private, "", f.now)
	request := AllocateServiceRequest{Invocation: mustOpaqueID(t, opaqueid.InvocationPrefix), Configuration: ProjectServiceConfiguration{Target: "localhost:3000"}}
	first, err := d.AllocatePublisherService(t.Context(), publisher, request, f.now)
	if err != nil {
		t.Fatal(err)
	}
	public, next, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replacement := mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix)
	const audience = "https://control.example/v1/publisher-keys/rotate"
	proof, err := publisherproof.Sign(publisher.ID, replacement, publisher.GrantID, audience, next, f.now)
	if err != nil {
		t.Fatal(err)
	}
	current, err := publisherproof.Sign(publisher.ID, publisher.KeyID, publisher.GrantID, publisherproof.RotationAudience(audience, replacement, public), private, f.now)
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
	if err := lockServiceForRun(ctx, gate, first.ID); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	workers.Go(func() {
		done <- d.RotatePublisherKey(ctx, access.Token, "", replacement, audience, public, proof, current, f.now)
	})
	pid := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
	// a new invocation can commit after inventory discovery but before rotation's
	// identity fence. the final fingerprint must restart with this new parent.
	request.Invocation = mustOpaqueID(t, opaqueid.InvocationPrefix)
	allocated := make(chan error, 1)
	var second ServiceRecord
	workers.Go(func() {
		var err error
		second, err = d.AllocatePublisherService(ctx, publisher, request, f.now)
		allocated <- err
	})
	if blocked := observePublisherVisitorPolicyProgress(t, ctx, d, pid, allocated); blocked != "" {
		t.Fatal("rotation fenced an undiscovered allocation before its identity decision", blocked)
	}
	newParent, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, newParent)
	if err := lockServiceForRun(ctx, newParent, second.ID); err != nil {
		t.Fatal(err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	waitForPostgresBlock(t, ctx, d, int32(newParent.Conn().PgConn().PID()), done)
	if err := newParent.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, done); err != nil {
		t.Fatal("rotation did not retry its changed allocation inventory", err)
	}
	if _, err := d.AllocatePublisherService(ctx, publisher, request, f.now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("old key recovered allocation after its replacement", err)
	}
	publisher.KeyID = replacement
	recovered, err := d.AllocatePublisherService(ctx, publisher, request, f.now)
	if err != nil || recovered.ID != second.ID {
		t.Fatal("inventory retry changed the new invocation's committed allocation", err)
	}
	var currentKeys int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.publisher_identity_keys WHERE publisher_identity_id=$1 AND retired_at IS NULL`, publisher.ID).Scan(&currentKeys); err != nil || currentKeys != 1 {
		t.Fatal("rotation retry installed more than one current signing key", currentKeys, err)
	}
}
