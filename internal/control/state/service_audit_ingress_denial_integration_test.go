package state

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/tcpport"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
)

func TestIntegrationIngressSelectionDenialAuditRequiresItsAdmissionReceipt(t *testing.T) {
	d, now, request, _, service, host := serviceReleaseProject(t, "tcp", false)
	ctx := t.Context()
	publisher := host.access(t, d, request, false).PublisherIdentity
	prepared, err := d.PrepareServiceRun(ctx, service.ID, publisher, "denial-audit", now, ServiceRunRequest{Metadata: service.ServiceMetadata})
	if err != nil {
		t.Fatal(err)
	}
	run, err := d.StartServiceRun(ctx, service.ID, prepared.RunID, prepared.RunNumber, publisher, now)
	if err != nil {
		t.Fatal(err)
	}
	installPrivateTestCertificate(t, d, prepared, run, now)
	for _, slot := range run.Connections {
		lease := RelayLeaseIdentity{RelayServiceID: slot.RelayServiceID}
		if err := d.pool.QueryRow(ctx, `SELECT relay_id,relay_run_id,relay_lease_revision
			FROM control.relay_leases WHERE relay_service_id=$1`, slot.RelayServiceID).Scan(&lease.RelayID, &lease.RelayRunID, &lease.RelayLeaseRevision); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ClaimServicePublisherConnection(ctx, slot.PublisherConnectionID, service.ID, run.RunID, run.RunNumber, slot.Revision, slot.Credential, netip.MustParseAddr("127.0.0.1"), lease, now); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ReadyServicePublisherConnection(ctx, slot.PublisherConnectionID, run.RunID, run.RunNumber, slot.Revision, lease, now); err != nil {
			t.Fatal(err)
		}
	}
	if state, err := d.HeartbeatServiceRun(ctx, service.ID, run.RunID, run.Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil || state.State != "ready" {
		t.Fatal("audit service is not ready", err)
	}
	ingress, err := d.RegisterIngress(ctx, IngressRegistration{
		IngressID: "selection-denial-audit", IngressRunID: mustOpaqueID(t, opaqueid.IngressRunPrefix),
		ProtocolVersion: 1, ServicePortRanges: []tcpport.Range{{First: service.Endpoint.Port, Last: service.Endpoint.Port}}, ConnectionCapacity: 64, IngressPoolID: PrimaryIngressPoolID,
	}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	visitor := mustOpaqueID(t, opaqueid.VisitorConnectionPrefix)
	if _, err := d.AdmitPublicServiceVisitor(ctx, ingress.IngressLeaseIdentity, PrimaryIngressPoolID, visitor,
		service.Endpoint.Port, netip.MustParseAddr("192.0.2.10"), now); err != nil {
		t.Fatal(err)
	}
	if err := d.ClosePublicServiceVisitor(ctx, ingress.IngressLeaseIdentity, visitor, now); err != nil {
		t.Fatal(err)
	}
	observation := serviceaudit.Observation{
		EventID: serviceaudit.NewID(), ServiceID: service.ID, ServiceKind: "service",
		VisitorConnectionID: visitor, SourceIP: "192.0.2.10", EventType: "connection.open",
		Outcome: "denied", Reason: "capacity", OccurredAt: now,
	}
	batch := serviceaudit.Batch{Events: []serviceaudit.Observation{observation, observation}}
	result, err := d.IngestIngressServiceObservations(ctx, ingress.IngressLeaseIdentity, batch, now)
	if err != nil || result.Accepted != 1 || result.Duplicates != 1 {
		t.Fatal("closed selection receipt did not authorize one deduplicated denial", result, err)
	}
	t.Run("publication expiry", func(t *testing.T) {
		wait, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		gate, err := d.pool.Begin(wait)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackTestTransaction(t, gate)
		if err := holdAuditWrites(wait, gate,
			auditWriteOwner{TeamID: text(service.TeamID)}); err != nil {
			t.Fatal(err)
		}
		event := observation
		event.EventID = serviceaudit.NewID()
		write := ingress.LeaseExpiresAt.Add(-2 * time.Second)
		expired := time.NewTimer(time.Hour)
		expired.Stop()
		defer expired.Stop()
		done := make(chan error, 1)
		workers := newIntegrationWorkers(t, cancel)
		defer workers.stop()
		workers.Go(func() {
			result, err := d.IngestIngressServiceObservations(wait, ingress.IngressLeaseIdentity,
				serviceaudit.Batch{Events: []serviceaudit.Observation{event}}, write)
			if result != (ServiceObservationResult{}) {
				done <- errors.New("expired ingress report returned counts")
				return
			}
			done <- err
		})
		waitForPostgresBlock(t, wait, d, int32(gate.Conn().PgConn().PID()), done)
		expired.Reset(2 * time.Second)
		<-expired.C
		if err := gate.Rollback(wait); err != nil {
			t.Fatal(err)
		}
		if err := awaitIntegrationResult(t, wait, done); err != ErrIngressLeaseStale {
			t.Fatal("publication wait extended an ingress lease", err)
		}
		workers.Wait()
		var count int
		if err := d.pool.QueryRow(wait, `SELECT count(*) FROM control.service_audit_events WHERE id=$1`,
			event.EventID).Scan(&count); err != nil || count != 0 {
			t.Fatal("expired ingress report committed during final publication", count, err)
		}
	})
	page, err := d.ListServiceAudit(ctx, request.TeamID, request.ActorID, ServiceAuditFilter{ServiceID: service.ID}, now)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range page.Events {
		if event.ID != observation.EventID {
			continue
		}
		found = true
		if event.RunID != "" || event.PublisherIdentityID != "" || event.ActorIdentityID != "" || event.DeviceID != "" ||
			event.ServiceID != service.ID || event.Outcome != "denied" || event.SourceDigest != auditSourceDigest(t, d, service.ID, observation.SourceIP) {
			t.Fatal("selection denial invented a serving run or authenticated visitor", event)
		}
	}
	if !found {
		t.Fatal("committed selection denial is absent from audit")
	}
	for _, test := range []struct {
		name   string
		change func(*serviceaudit.Observation)
	}{
		{"service", func(o *serviceaudit.Observation) { o.ServiceID = mustOpaqueID(t, opaqueid.ServicePrefix) }},
		{"visitor", func(o *serviceaudit.Observation) {
			o.VisitorConnectionID = mustOpaqueID(t, opaqueid.VisitorConnectionPrefix)
		}},
		{"source", func(o *serviceaudit.Observation) { o.SourceIP = "192.0.2.11" }},
		{"before receipt", func(o *serviceaudit.Observation) { o.OccurredAt = now.Add(-2 * time.Second) }},
		{"expired receipt", func(o *serviceaudit.Observation) { o.OccurredAt = now.Add(3 * time.Minute) }},
		{"allowed", func(o *serviceaudit.Observation) { o.Outcome = "allowed" }},
		{"closed", func(o *serviceaudit.Observation) { o.EventType, o.Outcome = "connection.close", "closed" }},
		{"request", func(o *serviceaudit.Observation) { o.EventType = "http.decision" }},
		{"authorization", func(o *serviceaudit.Observation) { o.Reason = "authorization" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := observation
			invalid.EventID = serviceaudit.NewID()
			test.change(&invalid)
			at := now
			if invalid.OccurredAt.After(at) {
				at = invalid.OccurredAt
			}
			if _, err := d.IngestIngressServiceObservations(ctx, ingress.IngressLeaseIdentity, serviceaudit.Batch{Events: []serviceaudit.Observation{invalid}}, at); err == nil {
				t.Fatal("selection denial escaped its exact pending receipt")
			}
		})
	}
	stale := ingress.IngressLeaseIdentity
	stale.IngressLeaseRevision++
	if _, err := d.IngestIngressServiceObservations(ctx, stale, batch, now); !errors.Is(err, ErrIngressLeaseStale) {
		t.Fatal("another ingress lease reported the denial", err)
	}
	other, err := d.RegisterIngress(ctx, IngressRegistration{
		IngressID: "another-selection-denial-audit", IngressRunID: mustOpaqueID(t, opaqueid.IngressRunPrefix),
		ProtocolVersion: 1, ServicePortRanges: []tcpport.Range{{First: service.Endpoint.Port, Last: service.Endpoint.Port}}, ConnectionCapacity: 64, IngressPoolID: PrimaryIngressPoolID,
	}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestIngressServiceObservations(ctx, other.IngressLeaseIdentity, batch, now); !errors.Is(err, ErrServiceAuditAccess) {
		t.Fatal("a current sibling ingress lease adopted another process's receipt", err)
	}
	// bind a fresh receipt to a real device and certificate. the original
	// closed receipt must never be reopened or rebound.
	f := servicePublicationFixture{database: d, now: now, service: service, run: run}
	certificate := newServiceAdmissionCertificate(t, f)
	authorizedVisitor := mustOpaqueID(t, opaqueid.VisitorConnectionPrefix)
	if _, err := d.AdmitPublicServiceVisitor(ctx, ingress.IngressLeaseIdentity, PrimaryIngressPoolID, authorizedVisitor,
		service.Endpoint.Port, netip.MustParseAddr("192.0.2.10"), now); err != nil {
		t.Fatal(err)
	}
	if decision, err := d.AuthorizeServiceClientCertificate(ctx, service.ID, run.RunID, run.Token, authorizedVisitor, run.RunNumber,
		netip.MustParseAddr("192.0.2.10"), service.Endpoint.Port, certificate, now); err != nil || !decision.Allowed || decision.Admitted {
		t.Fatal("native receipt did not acquire exact certificate authority", decision, err)
	}
	if err := d.ClosePublicServiceVisitor(ctx, ingress.IngressLeaseIdentity, authorizedVisitor, now); err != nil {
		t.Fatal(err)
	}
	observation.EventID, observation.VisitorConnectionID = serviceaudit.NewID(), authorizedVisitor
	if _, err := d.IngestIngressServiceObservations(ctx, ingress.IngressLeaseIdentity, serviceaudit.Batch{Events: []serviceaudit.Observation{observation}}, now); !errors.Is(err, ErrServiceAuditAccess) {
		t.Fatal("authorized visitor was reported as an unselected run-less denial", err)
	}
}
