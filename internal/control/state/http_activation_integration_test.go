package state

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

func TestIntegrationPublicHTTPActivation(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "http_demand")
	ctx := t.Context()
	r, saved, subject := testOnDemandEnvironment(t, d, now, "tunnels.example.test")
	relays := registerCertificatePlanRelays(t, d, now)
	lease := registerTestIngress(t, d, now)
	read := func() []OnDemandHTTPService {
		t.Helper()
		snapshot, err := d.ReadIngressServices(ctx, lease.IngressLeaseIdentity, now)
		if err != nil || len(snapshot.Runs) != 0 {
			t.Fatal("cold snapshot", err)
		}
		return snapshot.OnDemandHTTP
	}
	if len(read()) != 0 {
		t.Fatal("connector-only services advertised for public activation")
	}
	push := func() {
		t.Helper()
		r.ExpectedRevision = saved.Revision
		var err error
		saved, err = d.ApplyProjectConfiguration(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
	}
	web := r.Configuration.Services["web"]
	web.Public = new(true)
	web.HTTP = &config.HTTPService{Access: &config.Access{Mode: "restricted", IP: []string{"192.0.2.0/24"}}}
	r.Configuration.Services["web"] = web
	push()
	options := read()
	if len(options) != 1 || options[0].IP == nil || len(options[0].IP.Prefixes) != 1 {
		t.Fatal("missing cold HTTP hostname or IP policy", len(options))
	}
	target := options[0].Target
	if target.Hostname != saved.Services[1].Hostname || target.ServiceID != saved.Services[1].ServiceID ||
		target.AssignmentID != saved.AssignmentID || target.EndpointRevision < 1 {
		t.Fatal("wrong public endpoint or assignment", target)
	}
	allowed := netip.MustParseAddr("192.0.2.4")
	deny := func(identity IngressLeaseIdentity, entry HTTPActivationTarget, source netip.Addr, at time.Time, want error) {
		t.Helper()
		if demand, err := d.RequestHTTPActivation(ctx, identity, entry, source, at); demand != nil || !errors.Is(err, want) {
			t.Fatal("invalid HTTP activation", err, want)
		}
	}
	for _, change := range []func(*HTTPActivationTarget){
		func(entry *HTTPActivationTarget) {
			entry.AssignmentID = mustOpaqueID(t, opaqueid.IntegrationAssignmentPrefix)
		},
		func(entry *HTTPActivationTarget) { entry.EndpointRevision++ },
		func(entry *HTTPActivationTarget) { entry.Hostname = "p-abcdefghijkl.publishers." + entry.Hostname },
		func(entry *HTTPActivationTarget) { entry.ServiceID = saved.Services[0].ServiceID },
	} {
		invalid := target
		change(&invalid)
		deny(lease.IngressLeaseIdentity, invalid, allowed, now, ErrServiceAccess)
	}
	stale := lease.IngressLeaseIdentity
	stale.IngressLeaseRevision++
	deny(stale, target, allowed, now, ErrIngressLeaseStale)
	deny(lease.IngressLeaseIdentity, target, allowed, lease.LeaseExpiresAt, ErrIngressLeaseStale)
	deny(lease.IngressLeaseIdentity, target, netip.MustParseAddr("198.51.100.4"), now, ErrServiceAccess)
	checkActivationModeChange(t, d, r, saved, subject, func() {
		if len(read()) != 0 {
			t.Fatal("disabled launcher advertised for public activation")
		}
		deny(lease.IngressLeaseIdentity, target, allowed, now, ErrServiceAccess)
	})
	if after := read(); len(after) != 1 || after[0].Target != target {
		t.Fatal("restoring startup replaced the HTTP endpoint or assignment")
	}
	original := r.Via
	r.Via = approveTestInstallation(t, d, r, testInstallation(r, "warm", "ecs")).Name
	push()
	if len(read()) != 0 {
		t.Fatal("warm service advertised for cold activation")
	}
	r.Via = original
	push()
	deny(lease.IngressLeaseIdentity, target, allowed, now, ErrServiceAccess)
	var count int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.publisher_activations`).Scan(&count); err != nil || count != 0 {
		t.Fatal("ineligible requests left activation state", count, err)
	}
	options = read()
	if len(options) != 1 || options[0].Target.AssignmentID == target.AssignmentID {
		t.Fatal("missing replacement assignment")
	}
	first, err := d.RequestHTTPActivation(ctx, lease.IngressLeaseIdentity, options[0].Target, allowed, now)
	if err != nil || first == nil || first.LauncherARN == "" {
		t.Fatal("public HTTP did not request a publisher", err)
	}
	var sibling *PublisherDemand
	if _, err := d.SelectVisitorServiceRun(ctx, saved.Services[0].ServiceID, subject, now); !errors.As(err, &sibling) ||
		sibling.ActivationID != first.ActivationID || sibling.LauncherARN != "" {
		t.Fatal("private sibling did not join the same cold launch", err)
	}
	access := checkTaskPublisher(t, d, r, first, now)
	run := startDeploymentServiceRun(t, deploymentPublicationFixture{d: d, now: now}, access, target.ServiceID, "cold-http")
	readyDeploymentServiceRun(t, d, run, relays, now)
	if _, err := readIngressServiceRun(ctx, d, lease.IngressLeaseIdentity, target.ServiceID, run.run.RunID, now); err != nil {
		t.Fatal("activated HTTP service missing from ingress", err)
	}
	if err := d.RevokePublisherIdentity(ctx, r.TeamID, access.ID, r.ActorID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := readIngressServiceRun(ctx, d, lease.IngressLeaseIdentity, target.ServiceID, run.run.RunID, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("ingress retained a cached permission after revocation", err)
	}
	if _, err := d.BeginIngressDrain(ctx, lease.IngressLeaseIdentity, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	deny(lease.IngressLeaseIdentity, options[0].Target, allowed, now, ErrIngressLeaseStale)
}
