package state

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// keep the new publisher blocked through every existing visitor operation.
// releasing preparation before the request completes would hide this dependency.
func TestIntegrationPublicVisitorsProgressDuringSiblingPreparation(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		name := "new publisher"
		if replacement {
			name = "expired replacement"
		}
		t.Run(name, func(t *testing.T) { testPublicVisitorsDuringPreparation(t, replacement) })
	}
}

func testPublicVisitorsDuringPreparation(t *testing.T, replacement bool) {
	t.Helper()
	f, project := newNativeServiceAdmissionProjectFixture(t)
	d := f.database
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, err := d.pool.Exec(ctx, `UPDATE control.services SET publisher_pool=true WHERE id=$1`, f.service.ID); err != nil {
		t.Fatal(err)
	}
	f.service.PublisherPool = true
	certificate := newServiceAdmissionCertificate(t, f)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	devicePublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := d.EnrollVisitorDevice(ctx, f.actor(t), devicePublic, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ingress := registerNativeServiceAdmissionIngress(t, ctx, f, "startup-visitors")
	source := netip.MustParseAddr("192.0.2.30")
	visitor := mustOpaqueID(t, opaqueid.VisitorConnectionPrefix)
	if _, err := d.AdmitPublicServiceVisitor(ctx, ingress.IngressLeaseIdentity, PrimaryIngressPoolID, visitor,
		f.service.Endpoint.Port, source, time.Now()); err != nil {
		t.Fatal(err)
	}
	publisher := serviceReleasePublisher(t, d, project, time.Now())
	if replacement {
		before, err := d.PrepareServiceRun(ctx, f.service.ID, publisher, "before-replacement", time.Now(),
			ServiceRunRequest{Metadata: f.service.ServiceMetadata})
		if err != nil {
			t.Fatal(err)
		}
		old, err := d.StartServiceRun(ctx, f.service.ID, before.RunID, before.RunNumber, publisher, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.pool.Exec(ctx, `UPDATE control.service_runs SET publisher_expires_at=$2,serving_until=$2 WHERE id=$1`, old.RunID, time.Now()); err != nil {
			t.Fatal(err)
		}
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
		_, err := d.PrepareServiceRun(ctx, f.service.ID, publisher, "blocked-sibling",
			time.Now(), ServiceRunRequest{Metadata: f.service.ServiceMetadata})
		prepared <- err
	})
	writer := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), prepared)
	if !replacement {
		assertServiceHTTPAdmissionBlockedQuery(t, ctx, d, writer, "-- name: PrepareServiceRun")
	}
	for _, operation := range []string{"admission", "authorization", "status", "certificate issuance", "ingress audit"} {
		t.Run(operation, func(t *testing.T) {
			call, stop := context.WithTimeout(ctx, 2*time.Second)
			defer stop()
			at := time.Now()
			switch operation {
			case "ingress audit":
				event := serviceaudit.Observation{EventID: serviceaudit.NewID(), ServiceID: f.service.ID, ServiceKind: "service",
					RunID: f.run.RunID, RunNumber: f.run.RunNumber, VisitorConnectionID: visitor, SourceIP: source.String(),
					OccurredAt: at, EventType: "connection.open", Outcome: "forwarded"}
				result, err := d.IngestIngressServiceObservations(call, ingress.IngressLeaseIdentity,
					serviceaudit.Batch{Events: []serviceaudit.Observation{event}}, at)
				if err != nil || result.Accepted != 1 {
					t.Fatal("preparation excluded the existing visitor's ingress audit", result, err)
				}
			case "certificate issuance":
				if _, err := d.IssueServiceClientCertificate(call, f.service.ID, f.actor(t), device.ID, csr, at); err != nil {
					t.Fatal("sibling preparation excluded visitor credential issuance", err)
				}
			case "admission":
				id := mustOpaqueID(t, opaqueid.VisitorConnectionPrefix)
				_, err := d.AdmitPublicServiceVisitor(call, ingress.IngressLeaseIdentity, PrimaryIngressPoolID,
					id, f.service.Endpoint.Port, source, at)
				if err != nil {
					t.Fatal("sibling preparation excluded a new visitor to the existing run", err)
				}
				if err := d.ClosePublicServiceVisitor(call, ingress.IngressLeaseIdentity, id, at); err != nil {
					t.Fatal(err)
				}
			case "authorization":
				validity, err := d.AuthorizeServiceClientCertificate(call, f.service.ID, f.run.RunID, f.run.Token,
					visitor, f.run.RunNumber, source, f.service.Endpoint.Port, certificate, at)
				if err != nil || !validity.Allowed {
					t.Fatal("sibling preparation excluded visitor certificate authorization", err)
				}
			case "status":
				status, err := d.PublicServiceVisitorStatus(call, ingress.IngressLeaseIdentity, visitor, source, at)
				if err != nil || status.State == PublicServiceVisitorDenied {
					t.Fatal("sibling preparation excluded visitor status", status.State, err)
				}
			}
		})
	}
	select {
	case err := <-prepared:
		t.Fatal("preparation escaped the held publisher", err)
	default:
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, prepared); err != nil {
		t.Fatal(err)
	}
	if err := d.ClosePublicServiceVisitor(ctx, ingress.IngressLeaseIdentity, visitor, time.Now()); err != nil {
		t.Error(err)
	}
	for _, id := range []string{publisher.ID, f.publisher.ID} {
		if err := d.RevokePublisherIdentity(ctx, f.service.TeamID, id, f.actor(t), time.Now()); err != nil {
			t.Error(err)
		}
	}
	assertAssignmentTotals(t, d.pool, 0)
}

func TestIntegrationServiceReadersProgressDuringSiblingPreparation(t *testing.T) {
	f, _, _ := newRunAliasServiceFixture(t)
	f.run = f.publish(t, f.service)
	d := f.database
	preview := f.preview(t, "startup-readers", f.service)
	cookie := feedbackBrowserSecret(t, t.Context(), f, preview.ID, f.project.ActorID)
	browserSecret := base64.RawURLEncoding.EncodeToString(cookie)
	session := browserTestControlSession(t, d, f.project.ActorID, f.now)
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
		_, err := d.PrepareServiceRun(ctx, f.service.ID, publisher, "blocked-sibling", time.Now(),
			ServiceRunRequest{Metadata: f.service.ServiceMetadata})
		prepared <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), prepared)
	for _, operation := range []string{"management", "feedback", "reviewer feedback", "visitor token", "browser handoff", "publisher audit"} {
		t.Run(operation, func(t *testing.T) {
			call, stop := context.WithTimeout(ctx, 2*time.Second)
			defer stop()
			switch operation {
			case "publisher audit":
				at := time.Now()
				event := serviceaudit.Observation{EventID: serviceaudit.NewID(), ServiceID: f.service.ID, ServiceKind: "service",
					RunID: f.run.RunID, RunNumber: f.run.RunNumber, VisitorConnectionID: mustOpaqueID(t, opaqueid.VisitorConnectionPrefix),
					SourceIP: "192.0.2.9", OccurredAt: at, EventType: "http.decision", Outcome: "allowed"}
				result, err := d.IngestServiceRunObservations(call, f.service.ID, f.run.RunID, f.run.Token, f.run.RunNumber,
					serviceaudit.Batch{Events: []serviceaudit.Observation{event}}, at)
				if err != nil || result.Accepted != 1 {
					t.Fatal("preparation excluded the existing publisher's batched audit", result, err)
				}
			case "management":
				proof := managementActorProof(t, d, f.project.ActorID, "startup-management", time.Now())
				call = WithServiceActorProof(call, proof, proof.Nonce)
				if _, err := d.GetService(call, f.service.ID, f.project.ActorID); err != nil {
					t.Fatal("preparation excluded service inspection", err)
				}
			case "feedback":
				call = WithControlPrincipal(call, ControlPrincipal{IdentityID: f.project.ActorID, SessionID: session.SessionID})
				_, err := d.AuthorizeImplementerFeedback(call, f.project.ActorID, f.service.ID, preview.ID, "read", time.Now())
				if err != nil {
					t.Fatal("preparation excluded feedback authorization", err)
				}
			case "reviewer feedback":
				_, err := d.AuthorizeReviewerFeedback(call, f.auth(), preview.ID, "read", FeedbackActor{
					Kind: "reviewer", SourceIP: "192.0.2.9", BrowserCookieSecret: cookie,
				}, time.Now())
				if err != nil {
					t.Fatal("preparation excluded reviewer feedback", err)
				}
			case "visitor token":
				if _, err := d.IssueVisitorToken(call, testVisitorIssuer, f.auth().Subject, BrowserSessionTokenSource{Secret: browserSecret}, time.Now()); err != nil {
					t.Fatal("preparation excluded browser visitor permission", err)
				}
			case "browser handoff":
				if _, err := d.IssueControlBrowserHandoff(call, session.AccessToken, session.RefreshToken, f.service.ID, time.Hour, 24*time.Hour, time.Now()); err != nil {
					t.Fatal("preparation excluded browser sign-in", err)
				}
			}
		})
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, prepared); err != nil {
		t.Fatal(err)
	}
	if err := d.RevokePublisherIdentity(ctx, f.service.TeamID, publisher.ID, f.project.ActorID, time.Now()); err != nil {
		t.Error(err)
	}
	if err := d.CloseServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, time.Now()); err != nil && !errors.Is(err, ErrServiceAccess) {
		t.Error(err)
	}
	assertAssignmentTotals(t, d.pool, 0)
}

func TestIntegrationDeploymentPublicationProgressDuringSiblingPreparation(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d := f.d
	_, _, access, _ := f.approve(t, map[string][]string{"publish": {"web"}}, "")
	_, _, startup, _ := f.approve(t, map[string][]string{"publish": {"web"}}, "")
	serviceID := f.production.Services["web"].ID
	publisher := startup.PublisherIdentity
	service, err := d.GetService(t.Context(), serviceID, f.project.ActorID)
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
	if _, err := controlstatedb.New(gate).LockPublisherIdentity(ctx, publisher.ID); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	prepared := make(chan error, 1)
	workers.Go(func() {
		_, err := d.PrepareServiceRun(ctx, serviceID, publisher, "blocked-deployment", time.Now(),
			ServiceRunRequest{Metadata: service.ServiceMetadata})
		prepared <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), prepared)
	call, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	got, err := d.GetDeploymentPublication(call, f.scope(access), "production", "web", time.Now())
	if err != nil || got.ID != serviceID {
		t.Fatal("preparation excluded deployment publication selection", got.ID, err)
	}
	select {
	case err := <-prepared:
		t.Fatal("preparation escaped the held publisher", err)
	default:
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, prepared); err != nil {
		t.Fatal(err)
	}
	if err := d.RevokePublisherIdentity(ctx, f.project.TeamID, publisher.ID, f.project.ActorID, time.Now()); err != nil {
		t.Fatal(err)
	}
	assertAssignmentTotals(t, d.pool, 0)
}
