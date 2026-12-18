package state

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/madebyentropy/tnl/internal/control/oidc"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/failure"
)

func (f deploymentRevocationRunFixture) administrator(t *testing.T) ControlPrincipal {
	t.Helper()
	d := f.database
	owner := companyTestPrincipal(t, d, newOIDCSession(t, d, f.now), f.now)
	if owner.IdentityID != f.scope.ActorID {
		t.Fatal("fixture session is not the deployment manager")
	}
	member, err := controlstatedb.New(d.pool).GetTeamActorContext(t.Context(),
		controlstatedb.GetTeamActorContextParams{TeamID: f.scope.TeamID, IdentityID: owner.IdentityID})
	if err != nil {
		t.Fatal(err)
	}
	connection := companyTestConnection(t, d, f.scope.TeamID, owner, "approval", f.now)
	proof := OIDCIdentity{Issuer: connection.Issuer, Subject: owner.IdentityID, DisplayName: "Owner",
		AssertionDigest: sha256.Sum256([]byte("deployment-revocation-company")),
		AssertionExpiry: f.now.Add(time.Hour),
		TeamContexts: []oidc.TeamContext{{TeamID: f.scope.TeamID, IdentityConnectionID: connection.ID,
			ConnectionRevision: connection.Revision, SourceID: connection.SourceID,
			Subject: "directory/" + owner.IdentityID, AuthenticatedAt: f.now.Unix()}}}
	proof, err = companyBindTestIntent(t, d, proof, f.now)
	if err != nil {
		t.Fatal(err)
	}
	session, err := d.CreateOIDCControlSession(t.Context(), "tunnels.example.test", proof, time.Hour, 24*time.Hour, f.now)
	if err != nil {
		t.Fatal(err)
	}
	principal := companyTestPrincipal(t, d, session, f.now)
	if principal.IdentityID != f.scope.ActorID {
		t.Fatal("company proof replaced the deployment manager")
	}
	if err := d.UpdateCompanyMembershipDecision(t.Context(), principal, f.scope.TeamID,
		member.ActorMembershipID, CompanyMembershipDecision{PersonalAccountException: false}, f.now); err != nil {
		t.Fatal(err)
	}
	return principal
}

func TestIntegrationDeploymentPublisherRevocationRechecksHumanAfterPublication(t *testing.T) {
	for _, change := range []string{"expired-proof", "revoked-session"} {
		t.Run(change, func(t *testing.T) {
			f := newDeploymentRevocationRunFixtureForTeam(t, false, true)
			d := f.database
			principal := f.administrator(t)
			var deadline time.Time
			if change == "expired-proof" {
				if err := d.pool.QueryRow(t.Context(), `UPDATE control.company_session_contexts
					SET expires_at=clock_timestamp()+interval '2 seconds' WHERE session_id=$1
					RETURNING expires_at`, principal.SessionID).Scan(&deadline); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(WithControlPrincipal(t.Context(), principal), 10*time.Second)
			defer cancel()
			if _, err := d.GetDeployment(ctx, f.scope, f.replica.EnvironmentID); err != nil {
				t.Fatal("human manager was not authorized before the publication wait", err)
			}
			before := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID)
			caller, _ := openAuditAuthorityReader(t, servicePublicationFixture{database: d})
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if err := holdAuditWrites(ctx, gate,
				auditWriteOwner{TeamID: text(f.scope.TeamID)}); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				// deletion also changes visitor policy, which serializes with
				// session revocation. a process revocation can overlap it.
				if change == "revoked-session" {
					done <- f.revoke(ctx, caller)
					return
				}
				done <- caller.DeleteDeployment(ctx, f.scope, f.replica.EnvironmentID, f.replica.Revision, time.Now())
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			if change == "expired-proof" {
				// cross the fixed saved deadline only after observing the
				// final publication wait. do not rewrite it during the call.
				timer := time.NewTimer(time.Until(deadline))
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			} else {
				tag, err := gate.Exec(ctx, `UPDATE control.control_sessions
					SET revoked_at=CURRENT_TIMESTAMP,revoked_by=identity_id WHERE id=$1`, principal.SessionID)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("fixture did not revoke exactly one current manager session", tag.RowsAffected(), err)
				}
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			err = awaitIntegrationResult(t, ctx, done)
			if change == "revoked-session" {
				if !failure.Only(err, ErrPublisherIdentity) {
					t.Fatal("publisher revocation ignored session revocation", err)
				}
			} else if !errors.Is(err, ErrServiceAccess) || !errors.Is(err, ErrAuthorityAccess) || !failure.OnlyAny(err, ErrServiceAccess, ErrAuthorityAccess) {
				t.Fatal("deployment revocation ignored its human cutoff or hid an independent failure", err)
			}
			if after := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID); after != before {
				t.Fatal("expired human committed identity, grant, run, slot, lease, or audit changes")
			}
			workers.Wait()
		})
	}
}

func TestIntegrationDeploymentPublisherRevocationRechecksManagerDeadline(t *testing.T) {
	for _, boundary := range []string{"token", "grant"} {
		t.Run(boundary, func(t *testing.T) {
			f := newDeploymentRevocationRunFixture(t, false)
			d := f.database
			request, private := managementRegistration(t, f.scope, f.now)
			credential, err := d.RegisterDeploymentCredential(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			at := f.now
			if boundary == "grant" {
				at = credential.ExpiresAt.Add(-time.Second)
			}
			access := managementAccess(t, d, credential, private, at)
			if boundary == "token" {
				at = access.Until.Add(-time.Second)
			}
			scope := f.scope
			scope.ActorID, scope.AccessToken = "untrusted-actor", access.Token
			caller, _ := openAuditAuthorityReader(t, servicePublicationFixture{database: d})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			before := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID)
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if err := holdAuditWrites(ctx, gate,
				auditWriteOwner{TeamID: text(scope.TeamID)}); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done, entered := make(chan error, 1), make(chan time.Time, 1)
			workers.Go(func() {
				entered <- time.Now()
				done <- caller.DeleteDeployment(ctx, scope, f.replica.EnvironmentID, f.replica.Revision, at)
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			started := awaitIntegrationResult(t, ctx, entered)
			// cross the original authority deadline after observing final
			// publication's wait, without changing the saved credential.
			timer := time.NewTimer(time.Until(started.Add(time.Second + 50*time.Millisecond)))
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); !failure.Only(err, ErrPublisherIdentity) {
				t.Fatal("deployment revocation extended manager authority or hid an independent failure", err)
			}
			if after := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID); after != before {
				t.Fatal("expired manager committed publisher, grant, run, slot, lease, or audit changes")
			}
			if err := caller.AuthorizeConnectorPeerWatch(ctx, f.run.ServiceID, f.run.RunID,
				f.run.RunNumber, f.run.Token, f.now); err != nil {
				t.Fatal("expired management attempt retained locks or disabled the target", err)
			}
			workers.Wait()
		})
	}
}

func TestIntegrationDeploymentManagementExpiryDuringPoolWait(t *testing.T) {
	f := newDeploymentRevocationRunFixture(t, false)
	d := f.database
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	request, private := managementRegistration(t, f.scope, f.now)
	credential, err := d.RegisterDeploymentCredential(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	access := managementAccess(t, d, credential, private, f.now)
	scope := f.scope
	scope.ActorID, scope.AccessToken = "", access.Token
	env, err := d.GetDeployment(ctx, scope, f.replica.EnvironmentID)
	if err != nil {
		t.Fatal(err)
	}
	caller, tracer := openAuditAuthorityReader(t, servicePublicationFixture{database: d})
	config := caller.pool.Config()
	trace := &observationWaitTracer{connectionTracer: tracer.connectionTracer, boundary: "pool", reached: make(chan struct{})}
	config.ConnConfig.Tracer, config.MaxConns = trace, 1
	caller.pool.Close()
	caller.pool, err = pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	held, err := caller.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	before := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID)
	done := make(chan error, 1)
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	const remaining = 250 * time.Millisecond
	workers.Go(func() {
		call := context.WithValue(ctx, observationWaitKey{}, true)
		done <- caller.DeleteDeployment(call, scope, env.ID, env.Revision, access.Until.Add(-remaining))
	})
	awaitIntegrationResult(t, ctx, trace.reached)
	// the token expires while the only connection is still checked out.
	select {
	case <-time.After(remaining):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	held.Release()
	if err := awaitIntegrationResult(t, ctx, done); !failure.Only(err, ErrPublisherIdentity) {
		t.Fatal("pool wait extended management authority", err)
	}
	if snapshotDeploymentRevocation(t, ctx, d, f.replica.ID) != before {
		t.Fatal("expired manager changed publication state")
	}
}

func TestIntegrationDeploymentPublisherRevocationKeepsDeadlineAcrossInventoryRetry(t *testing.T) {
	for _, boundary := range []string{"expired-proof", "revoked-session"} {
		t.Run(boundary, func(t *testing.T) {
			f := newDeploymentRevocationRunFixtureForTeam(t, false, true, "db", "web")
			d := f.database
			principal := f.administrator(t)
			var assignment DeploymentPublisherServiceAssignment
			for _, selected := range f.replica.Services {
				if selected.Service == "web" {
					assignment = selected
				}
			}
			if assignment.ServiceID == "" {
				t.Fatal("fixture requires an unstarted second service")
			}
			access := f.replica.PublisherAccess
			caller, trace := openAuditAuthorityReader(t, servicePublicationFixture{database: d})
			config := caller.pool.Config()
			paused := &publisherRevocationPauseTracer{auditAuthorityTracer: trace, beforePublisher: make(chan chan struct{})}
			paused.enabled.Store(true)
			config.ConnConfig.Tracer = paused
			caller.pool.Close()
			var err error
			caller.pool, err = pgxpool.NewWithConfig(t.Context(), config)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			var deadline time.Time
			if boundary == "expired-proof" {
				if err := d.pool.QueryRow(ctx, `UPDATE control.company_session_contexts
					SET expires_at=clock_timestamp()+interval '1 second' WHERE session_id=$1
					RETURNING expires_at`, principal.SessionID).Scan(&deadline); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			workers.Go(func() { done <- f.revoke(WithControlPrincipal(ctx, principal), caller) })
			proceed := awaitIntegrationResult(t, ctx, paused.beforePublisher)
			paused.enabled.Store(false)
			if trace.begins.Load() != 1 {
				t.Fatal("fixture did not pause the first inventory attempt", trace.begins.Load())
			}
			// the first cursor has closed but the target fence has not been
			// sent. commit a real preparation that changes its parent mode.
			preparation, err := d.PrepareServiceRun(ctx, assignment.ServiceID, access.PublisherIdentity,
				"manager-deadline-churn", f.now, ServiceRunRequest{Metadata: ServiceMetadata{
					Protocol: assignment.Configuration.Protocol, PublisherPool: true, TrustRevision: assignment.TrustRevision,
				}})
			if err != nil {
				t.Fatal(err)
			}
			before := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID)
			if boundary == "expired-proof" {
				select {
				case <-time.After(time.Until(deadline)):
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			} else if tag, err := d.pool.Exec(ctx, `UPDATE control.control_sessions SET revoked_at=now(),revoked_by=identity_id WHERE id=$1`, principal.SessionID); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("failed to revoke the administrator session", err)
			}
			close(proceed)
			if err := awaitIntegrationResult(t, ctx, done); !failure.Only(err, ErrPublisherIdentity) {
				t.Fatal("inventory retry extended the original manager deadline or hid an independent failure", err)
			}
			if trace.begins.Load() != 2 {
				t.Fatal("deadline proof did not cross a clean inventory retry", trace.begins.Load())
			}
			if after := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID); after != before {
				t.Fatal("expired inventory retry committed publisher, grant, run, slot, lease, or audit changes")
			}
			if err := d.AuthorizeConnectorPeerWatch(ctx, f.run.ServiceID, f.run.RunID,
				f.run.RunNumber, f.run.Token, f.now); err != nil {
				t.Fatal("expired retry disabled the original target run", err)
			}
			if _, err := d.StartServiceRun(ctx, assignment.ServiceID, preparation.RunID, preparation.RunNumber,
				access.PublisherIdentity, f.now); err != nil {
				t.Fatal("expired retry retained locks or disabled the concurrent preparation", err)
			}
			workers.Wait()
			t.Logf("boundary=%s original_deadline_preserved=true clean_inventory_rollbacks=1", boundary)
		})
	}
}
