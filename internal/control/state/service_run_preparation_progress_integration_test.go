package state

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationExistingRunProgressDuringSiblingPreparation(t *testing.T) {
	f, _, _ := newRunAliasServiceFixture(t)
	f.run = f.publish(t, f.service)
	d := f.database
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	enrollment := publisherEnrollment(t, d, serviceTestAuthority{TeamID: f.service.TeamID, ActingIdentityID: f.project.ActorID},
		PublisherScope{TeamID: f.service.TeamID, Kind: "service", ServiceID: f.service.ID}, time.Now())
	public, _, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := d.RedeemPublisherEnrollment(ctx, enrollment.Key, public, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := controlstatedb.New(gate).LockPublisherIdentity(ctx, publisher.ID); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	prepared := make(chan error, 1)
	workers.Go(func() {
		_, err := d.PrepareServiceRun(ctx, f.service.ID, publisher, "sibling", time.Now(),
			ServiceRunRequest{Metadata: f.service.ServiceMetadata})
		prepared <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), prepared)
	for _, operation := range []string{"policy", "heartbeat", "close"} {
		t.Run(operation, func(t *testing.T) {
			call, stop := context.WithTimeout(ctx, 2*time.Second)
			defer stop()
			switch operation {
			case "policy":
				policy, err := d.ReadPublisherVisitorPolicy(call, visitorscope.Scope{Kind: visitorscope.Service, ID: f.service.ID},
					f.run.RunID, f.run.RunNumber, f.run.Token, 0, time.Now())
				if err != nil || !policy.Policy.Enabled || !policy.Policy.ValidUntil.After(time.Now()) {
					t.Fatal("sibling preparation excluded current policy", err)
				}
			case "heartbeat":
				state, err := d.HeartbeatServiceRun(call, f.service.ID, f.run.RunID, f.run.Token, time.Now(),
					ServiceRunHealth{Healthy: true, StreamCapacity: 64})
				if err != nil || state.State != "ready" || state.RunNumber != f.run.RunNumber {
					t.Fatal("sibling preparation excluded exact-run renewal", err)
				}
			case "close":
				if err := d.CloseServiceRun(call, f.service.ID, f.run.RunID, f.run.Token, time.Now()); err != nil {
					t.Fatal("sibling preparation excluded exact-run closure", err)
				}
			}
		})
	}
	select {
	case err := <-prepared:
		t.Fatal("preparation escaped its held publisher row", err)
	default:
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, prepared); err != nil {
		t.Fatal("preparation did not complete after release", err)
	}
	if err := d.RevokePublisherIdentity(ctx, f.service.TeamID, publisher.ID, f.project.ActorID, time.Now()); err != nil {
		t.Fatal("sibling cleanup", err)
	}
	assertAssignmentTotals(t, d.pool, 0)
}
