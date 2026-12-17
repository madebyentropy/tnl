package state

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationProjectPublisherLimit(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, r, now := f.d, f.project, f.now
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	d.ConfigureProjectPublisherLimits(map[string]int{r.TeamID + "/" + r.ProjectKey: 1})
	other := r
	other.ProjectKey, other.ProjectLabel, other.SourceFingerprint = "store", "store", strings.Repeat("b", 64)
	if _, err := d.PushEnvironment(ctx, other); err != nil {
		t.Fatal(err)
	}
	// two processes compete for one project. both can still serve store.
	type registration struct {
		proof VerifiedPublisher
		pub   IntegrationPublisher
		err   error
	}
	start := make(chan struct{})
	done := make(chan registration, 2)
	for _, id := range []string{"first", "second"} {
		proof, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, id, "", now)
		workers.Go(func() {
			select {
			case <-start:
			case <-ctx.Done():
				return
			}
			pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
			done <- registration{proof, pub, err}
		})
	}
	close(start)
	owner, waiting := awaitIntegrationResult(t, ctx, done), awaitIntegrationResult(t, ctx, done)
	if len(owner.pub.Assignments) < len(waiting.pub.Assignments) {
		owner, waiting = waiting, owner
	}
	if owner.err != nil || waiting.err != nil || len(owner.pub.Assignments) != 3 ||
		len(waiting.pub.Assignments) != 1 || waiting.pub.Assignments[0].Project != other.ProjectKey {
		t.Fatal("project admission split environments, blocked another project or exceeded the limit", owner.err, waiting.err)
	}
	renew := func(p registration, at time.Time) IntegrationPublisher {
		t.Helper()
		p.proof.VerifiedAt, p.proof.ExpiresAt = at, at.Add(2*time.Minute)
		next, err := d.RegisterIntegrationPublisher(ctx, p.proof, at)
		if err != nil || next.ID != p.pub.ID {
			t.Fatal("renew", err)
		}
		return next
	}
	for _, p := range []registration{owner, waiting} {
		if next := renew(p, now.Add(time.Minute)); !slices.Equal(next.Assignments, p.pub.Assignments) {
			t.Fatal("renewing at capacity changed existing grants")
		}
	}
	// another integration for the same project shares its budget.
	aws := testInstallation(r, "cloud", "ecs")
	i := approveTestInstallation(t, d, r, aws)
	current, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, r.ActorID, r.Deployment)
	if err != nil {
		t.Fatal(err)
	}
	r.Deployment, r.Via, r.ExpectedRevision = "test", i.Name, current.Revision
	if _, err := d.PushEnvironment(ctx, r); err != nil {
		t.Fatal(err)
	}
	task, _ := testPublisherProof(t, aws, i.ID, "task", "", now.Add(time.Minute))
	idle, err := d.RegisterIntegrationPublisher(ctx, task, task.VerifiedAt)
	if err != nil || len(idle.Assignments) != 0 {
		t.Fatal("another integration bypassed the project limit", err)
	}
	if err := d.RevokePublisherIdentity(ctx, r.TeamID, owner.pub.ID, r.ActorID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	next := renew(waiting, now.Add(90*time.Second))
	if len(next.Assignments) != 3 || !slices.Contains(next.Assignments, waiting.pub.Assignments[0]) {
		t.Fatal("revocation did not release capacity or replaced an unrelated grant")
	}
	task.VerifiedAt, task.ExpiresAt = now.Add(2*time.Minute), now.Add(4*time.Minute)
	if stillIdle, err := d.RegisterIntegrationPublisher(ctx, task, task.VerifiedAt); err != nil || len(stillIdle.Assignments) != 0 {
		t.Fatal("admitted a second owner before expiry", err)
	}
	task.VerifiedAt, task.ExpiresAt = next.ExpiresAt, next.ExpiresAt.Add(2*time.Minute)
	active, err := d.RegisterIntegrationPublisher(ctx, task, task.VerifiedAt)
	if err != nil || active.ID != idle.ID || len(active.Assignments) != 1 || active.Assignments[0].Name != "test" {
		t.Fatal("warm task did not acquire expired capacity", err)
	}
}

func TestIntegrationProjectPublisherLimitWait(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, r := f.d, f.project
	d.ConfigureProjectPublisherLimits(map[string]int{r.TeamID + "/" + r.ProjectKey: 1})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	p, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, "first", "", f.now)
	first, err := d.RegisterIntegrationPublisher(ctx, p, f.now)
	if err != nil || len(first.Assignments) != 2 {
		t.Fatal(err)
	}
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := gate.Exec(ctx, `SELECT id FROM control.publisher_grants WHERE id=$1 FOR UPDATE`, first.Assignments[0].GrantID); err != nil {
		t.Fatal(err)
	}
	p.VerifiedAt = first.ExpiresAt.Add(-time.Minute)
	p.ExpiresAt = p.VerifiedAt.Add(2 * time.Minute)
	renewed := make(chan error, 1)
	workers.Go(func() {
		_, err := d.RegisterIntegrationPublisher(ctx, p, p.VerifiedAt)
		renewed <- err
	})
	pid := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), renewed)
	// the old deadline has passed on the incoming request's clock, but the
	// previous owner is still committing a renewal.
	app, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, "app", "", first.ExpiresAt)
	app.App = &controlv1.IntegrationAppSelection{Team: first.Team, Project: r.ProjectKey, Environment: r.Deployment}
	arrived := make(chan error, 1)
	workers.Go(func() {
		_, err := d.RegisterIntegrationPublisher(ctx, app, app.VerifiedAt)
		arrived <- err
	})
	waitForPostgresBlock(t, ctx, d, pid, arrived)
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, renewed); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, arrived); !errors.Is(err, ErrProjectPublisherLimit) {
		t.Fatal("admission missed the committed renewal", err)
	}
	if err := d.RevokePublisherIdentity(ctx, r.TeamID, first.ID, r.ActorID, first.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if retry, err := d.RegisterIntegrationPublisher(ctx, app, app.VerifiedAt); err != nil || len(retry.Assignments) != 1 {
		t.Fatal("capacity denial consumed the applicant key", err)
	}
}

func TestIntegrationProjectPublisherLimitDuringLaunch(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "publisher_limit_launch")
	r, saved, subject := testOnDemandEnvironment(t, d, now, "example.test")
	d.ConfigureProjectPublisherLimits(map[string]int{r.TeamID + "/" + r.ProjectKey: 1})
	ctx := t.Context()
	registerCertificatePlanRelays(t, d, now)
	_, err := d.SelectVisitorServiceRun(ctx, saved.Services[0].ServiceID, subject, now)
	var demand *MicroVMDemand
	if !errors.As(err, &demand) {
		t.Fatal(err)
	}
	// another environment fills the project while the VM is starting.
	stage := projectServiceSelection(r, "staging", "web")
	stage.ExpectedRevision = saved.Revision
	host := pairPublicationHost(t, d, &stage)
	if _, err := d.PushEnvironment(ctx, stage); err != nil {
		t.Fatal(err)
	}
	active := host.access(t, d, stage, false)
	if err := d.RecordMicroVMLaunch(ctx, *demand, fixtureVM); err != nil {
		t.Fatal(err)
	}
	var integration string
	if err := d.pool.QueryRow(ctx, `SELECT integration_id FROM control.integration_assignments WHERE id=$1`, demand.AssignmentID).Scan(&integration); err != nil {
		t.Fatal(err)
	}
	proof, _ := testPublisherProof(t, testInstallation(r, r.Via, "microvm"), integration, fixtureVM, demand.ActivationID, now)
	if _, err := d.RegisterIntegrationPublisher(ctx, proof, now); !errors.Is(err, ErrProjectPublisherLimit) {
		t.Fatal("VM took a second place or received an empty lease", err)
	}
	if err := d.RevokePublisherIdentity(ctx, r.TeamID, active.ID, r.ActorID, now); err != nil {
		t.Fatal(err)
	}
	if pub, err := d.RegisterIntegrationPublisher(ctx, proof, now); err != nil || len(pub.Assignments) != 1 || pub.Assignments[0].ID != demand.AssignmentID {
		t.Fatal("retry lost the confirmed VM or its assignment", err)
	}
}
