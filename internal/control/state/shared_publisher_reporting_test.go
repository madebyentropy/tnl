package state

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

type mixedAuditReport struct {
	batch  serviceaudit.Batch
	result ServiceObservationResult
	err    error
}

// keep every attempt, including a commit whose response failed. no caller
// retries run in the traffic loop; the separate replay checks deduplication.
func (a *mixedPublisherActivity) report(ctx context.Context, control *Database, run ServiceRunState, count int) {
	a.reported = make(chan error, 1)
	a.workers.Go(func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for sequence := 0; ; sequence++ {
			report := mixedAuditReport{}
			err := mixedActivityCall(ctx, &a.audits, "audit", 5*time.Second, func(call context.Context) error {
				visitor, err := opaqueid.New(opaqueid.VisitorConnectionPrefix)
				if err != nil {
					return err
				}
				now := time.Now().UTC().Truncate(time.Microsecond)
				report.batch = mixedAuditBatch(run, visitor, sequence, count, now)
				report.result, report.err = control.IngestServiceRunObservations(call, run.ServiceID, run.RunID, run.Token,
					run.RunNumber, report.batch, now)
				if report.err == nil && (report.result.Accepted != count || report.result.Duplicates != 0) {
					report.err = fmt.Errorf("fresh report acknowledged accepted=%d duplicates=%d, want %d fresh events",
						report.result.Accepted, report.result.Duplicates, count)
				}
				return report.err
			})
			report.err = err
			a.reports = append(a.reports, report)
			if sequence == 0 {
				a.reported <- err
			}
			if !mixedActivityWait(ctx, a.stop, tick.C) {
				return
			}
		}
	})
}

func mixedAuditBatch(run ServiceRunState, visitor string, sequence, count int, now time.Time) serviceaudit.Batch {
	batch := serviceaudit.Batch{Events: make([]serviceaudit.Observation, count)}
	for index := range batch.Events {
		batch.Events[index] = serviceaudit.Observation{
			EventID:   serviceaudit.StableID(run.RunID, "mixed-report", fmt.Sprintf("%d/%d", sequence, index)),
			ServiceID: run.ServiceID, ServiceKind: "service", RunID: run.RunID, RunNumber: run.RunNumber,
			VisitorConnectionID: visitor, SourceIP: "192.0.2.10", EventType: "http.decision",
			Outcome: "allowed", OccurredAt: now,
		}
	}
	return batch
}

// the caller joins the reporter first, while the run is still authorized.
func (a *mixedPublisherActivity) replayReport(ctx context.Context, control *Database, run ServiceRunState) error {
	if len(a.reports) == 0 {
		return errors.New("no audit report was attempted")
	}
	report := a.reports[len(a.reports)-1]
	if report.err != nil {
		return report.err
	}
	got, err := control.IngestServiceRunObservations(ctx, run.ServiceID, run.RunID, run.Token, run.RunNumber, report.batch, time.Now())
	if err == nil && (got.Accepted != 0 || got.Duplicates != len(report.batch.Events)) {
		return fmt.Errorf("committed replay acknowledged accepted=%d duplicates=%d, want only %d duplicates",
			got.Accepted, got.Duplicates, len(report.batch.Events))
	}
	return err
}

func (a *mixedPublisherActivity) awaitReport(ctx context.Context) error {
	select {
	case err := <-a.reported:
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func reportMixedAudits(t *testing.T, d *Database, activities [][]*mixedPublisherActivity, workflows []mixedWorkflowResult, members []DeploymentPublisherIdentity, team string) {
	t.Helper()
	var calls []mixedWorkflowResult
	var offered, accepted, duplicates, uncertain, overlap int
	for publisher, phases := range activities {
		for phase, activity := range phases {
			calls = append(calls, activity.audits...)
			for _, call := range activity.audits {
				stage := call.stages["audit"]
				if stage.err != nil || !stage.attempted {
					t.Errorf("publisher=%d phase=%d continuous=audit attempted=%t error=%v", publisher, phase, stage.attempted, stage.err)
				}
				for sibling, workflow := range workflows {
					if sibling == publisher {
						continue
					}
					start := workflow.stages["enrollment-create"]
					if stage.attempted && start.attempted && stage.started.Before(start.started.Add(start.elapsed)) &&
						start.started.Before(stage.started.Add(stage.elapsed)) {
						overlap++
						break
					}
				}
			}
			var previous int64
			for _, report := range activity.reports {
				offered += len(report.batch.Events)
				accepted += report.result.Accepted
				duplicates += report.result.Duplicates
				if report.err != nil {
					// a failed response does not establish whether commit ran.
					uncertain += len(report.batch.Events)
					continue
				}
				ctx, stop := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
				verifyMixedAuditReport(t, ctx, d, report.batch, team, members[publisher].PublisherIdentityID, &previous)
				stop()
			}
		}
	}
	logMixedStage(t, "continuous-audit", summarizeMixedStage(calls, "audit"))
	t.Logf("audit_events_offered=%d accepted=%d duplicates=%d uncertain=%d reports_overlapping_new_enrollment=%d",
		offered, accepted, duplicates, uncertain, overlap)
	if len(calls) == 0 {
		t.Error("reporting workload completed without an audit attempt")
	}
}

func verifyMixedAuditReport(t *testing.T, ctx context.Context, d *Database, batch serviceaudit.Batch, team, publisher string, previous *int64) {
	t.Helper()
	ids := make([]string, len(batch.Events))
	for index, event := range batch.Events {
		ids[index] = event.EventID
	}
	rows, err := controlstatedb.New(d.pool).ListServiceAuditEventsByID(ctx, ids)
	if err != nil {
		t.Error("read committed report", err)
		return
	}
	byID := make(map[string]controlstatedb.ControlServiceAuditEvent, len(rows))
	for _, row := range rows {
		byID[row.ID] = row
	}
	source := auditSourceDigest(t, d, batch.Events[0].ServiceID, batch.Events[0].SourceIP)
	for _, event := range batch.Events {
		row, found := byID[event.EventID]
		if !found || row.TeamID.String != team || row.ServiceID != event.ServiceID || row.RunID.String != event.RunID ||
			row.EventType != event.EventType || !row.OccurredAt.Time.Equal(event.OccurredAt) ||
			row.VisitorConnectionID.String != event.VisitorConnectionID || row.Outcome.String != event.Outcome ||
			row.Reason.String != event.Reason || row.PublisherIdentityID.String != publisher || row.ActorIdentityID.Valid || row.DeviceID.Valid ||
			row.SourceDigest.String != source || row.Cursor <= *previous {
			t.Errorf("acknowledged audit event changed, disappeared, or lost its insertion order: id=%s", event.EventID)
		}
		*previous = row.Cursor
	}
}

// history uses the real lifecycle outside the measured traffic window. keep the
// closed runs, memberships, keys, and enrollment records; revoke all live grants.
func seedMixedPublisherHistory(t *testing.T, d *Database, scope DeploymentScope, selector, service string, count int) {
	t.Helper()
	if count == 0 {
		return
	}
	var trust int64
	if err := d.pool.QueryRow(t.Context(), `SELECT trust_revision FROM control.services WHERE id=$1`, service).Scan(&trust); err != nil {
		t.Fatal(err)
	}
	for index := range count {
		now := time.Now()
		enrollment, err := d.CreateDeploymentPublisherEnrollment(t.Context(), CreateDeploymentPublisherEnrollmentRequest{
			DeploymentScope: scope, Selector: selector, Services: []string{"web"},
			IdempotencyKey: fmt.Sprintf("history-%d", index), MaxMembers: 1, Lifetime: time.Hour, Now: now,
		})
		if err != nil {
			t.Fatal("create historical enrollment", index, err)
		}
		public, private, err := publisherproof.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		member, err := d.RedeemDeploymentPublisherEnrollment(t.Context(), enrollment.Key, public, now)
		if err != nil {
			t.Fatal("redeem historical enrollment", index, err)
		}
		var grant string
		if err := d.pool.QueryRow(t.Context(), `SELECT grant_id FROM control.deployment_publisher_service_grants
			WHERE publisher_identity_id=$1 AND team_id=$2 AND project_key=$3 AND service='web'`,
			member.PublisherIdentityID, scope.TeamID, scope.ProjectKey).Scan(&grant); err != nil {
			t.Fatal(err)
		}
		assertion, err := publisherproof.Sign(member.PublisherIdentityID, member.KeyID, grant, publisherTestAudience, private, now)
		if err != nil {
			t.Fatal(err)
		}
		access, err := d.ExchangePublisherAssertion(t.Context(), member.PublisherIdentityID, grant, publisherTestAudience, assertion, "", now)
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := d.PrepareServiceRun(t.Context(), service, access.PublisherIdentity, fmt.Sprintf("history-%d", index), now,
			ServiceRunRequest{Metadata: ServiceMetadata{Protocol: "http", PublisherPool: true, TrustRevision: trust}})
		if err != nil {
			t.Fatal("prepare historical run", index, err)
		}
		run, err := d.StartServiceRun(t.Context(), service, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, now)
		if err != nil {
			t.Fatal("start historical run", index, err)
		}
		if err := d.CloseServiceRun(t.Context(), service, run.RunID, run.Token, now); err != nil {
			t.Fatal("close historical run", index, err)
		}
		if err := d.RevokeDeploymentPublisher(t.Context(), scope, selector, member.PublisherIdentityID, now); err != nil {
			t.Fatal("revoke historical publisher", index, err)
		}
	}
}

func TestMixedAuditBatchKeepsStableFactsAndDistinctIDs(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	run := ServiceRunState{ServiceID: mustOpaqueID(t, opaqueid.ServicePrefix), RunID: mustOpaqueID(t, opaqueid.ServiceRunPrefix), RunNumber: 7}
	visitor := mustOpaqueID(t, opaqueid.VisitorConnectionPrefix)
	first := mixedAuditBatch(run, visitor, 1, serviceaudit.MaxBatch, now)
	second := mixedAuditBatch(run, visitor, 2, serviceaudit.MaxBatch, now)
	seen := make(map[string]bool)
	for _, batch := range []serviceaudit.Batch{first, second} {
		if err := validateObservationBatch(batch, now); err != nil {
			t.Fatal("workload generated an invalid report", err)
		}
		for _, event := range batch.Events {
			if seen[event.EventID] || event.RunID != run.RunID || event.RunNumber != run.RunNumber || event.ServiceID != run.ServiceID {
				t.Fatal("workload reused an event ID or changed its run")
			}
			seen[event.EventID] = true
		}
	}
	replay := mixedAuditBatch(run, visitor, 1, serviceaudit.MaxBatch, now)
	if !reflect.DeepEqual(first, replay) {
		t.Fatal("replay changed event facts")
	}
}
