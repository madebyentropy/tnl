package state

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherDiagnosticsFreshness(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "publisher_diagnostics")
	ctx := t.Context()
	m := observability.New("control")
	t.Cleanup(func() { _ = m.Shutdown(t.Context()) })
	d.Instrument(m)
	ctx = observability.WithMetrics(ctx, m)
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{"api": {Target: "localhost:3000"}}}
	r = selectedProjectRequest(r, "remote")
	host := pairPublicationHost(t, d, &r)
	project, err := d.PushEnvironment(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	p := host.register(t, d, r, false)
	const audience = "https://control.example/v1/publisher-runtime"
	run := strings.Repeat("a", 32)
	observe := func(action string, epoch int64, at time.Time) error {
		proof, err := publisherproof.Sign(p.ID, p.KeyID, publisherproof.RuntimeScope(p.GrantID, action, run, epoch, ""), audience, p.private, at)
		if err != nil {
			t.Fatal(err)
		}
		_, err = d.PublisherRuntime(ctx, PublisherRuntimeRequest{PublisherIdentityID: p.ID, ScopeID: p.GrantID, ProcessRunID: run, Action: action, Assertion: proof, Audience: audience, ExpectedEpoch: epoch, Now: at})
		return err
	}
	if err := observe("start", 0, now); err != nil {
		t.Fatal(err)
	}
	if err := observe("renew", 0, now); !errors.Is(err, ErrPublisherRuntimeStale) {
		t.Fatal("stale runtime was not rejected", err)
	}
	read := func(revision, epoch int64, at time.Time) {
		t.Helper()
		status, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, r.ActorID, "remote")
		if err != nil || status.Revision != revision || len(status.Publishers) != 1 || status.Publishers[0].Publisher == nil ||
			*status.Publishers[0].Publisher != p.display || status.Publishers[0].State != "preparing" {
			t.Fatal("a process observation cannot make a service ready", err)
		}
		runtime, err := publisherRuntimeStatus(ctx, controlstatedb.New(d.pool), p.ID, at)
		if err != nil || runtime == nil || !runtime.Active || runtime.Epoch != epoch || runtime.ProcessRunID != run ||
			!runtime.LastSeenAt.Equal(at) || !runtime.LeaseExpiresAt.Equal(*p.ExpiresAt) {
			t.Fatal("observation lost its epoch, receipt time or fixed process deadline", runtime, err)
		}
	}
	read(project.Revision, 1, now)
	restartedAt := now.Add(time.Second)
	run = strings.Repeat("b", 32)
	if err := observe("start", 1, restartedAt); err != nil {
		t.Fatal(err)
	}
	read(project.Revision, 2, restartedAt)
	r.ExpectedRevision = project.Revision
	r.Configuration.Settings = &DeploymentSettings{Description: "changed"}
	if _, err := d.PushEnvironment(ctx, r); err != nil {
		t.Fatal(err)
	}
	read(project.Revision+1, 2, restartedAt)
	if err := observe("renew", 2, *p.ExpiresAt); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("observation renewed an expired registration", err)
	}
	status, err := publisherRuntimeStatus(ctx, controlstatedb.New(d.pool), p.ID, *p.ExpiresAt)
	if err != nil || status == nil || status.Active || !status.LastSeenAt.Equal(restartedAt) {
		t.Fatal("expired runtime retained readiness or changed last seen", status, err)
	}
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(w.Body.String(), `tnl_reason="stale"`) || !strings.Contains(w.Body.String(), "tnl_control_publisher_runtime_duration_seconds_count") {
		t.Fatal("signed runtime stale result missing")
	}
}
