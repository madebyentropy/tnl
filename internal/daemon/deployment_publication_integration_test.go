package daemon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/publisher/adhoc"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationDeploymentPublicationRealControlAndVisitor(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	testutil.UseClientKeychain(t)
	f := newServiceRuntimeFixture(t, false, nil)
	visitor, ingress := publicationVisitor(t, f)
	pair, publisher := pairedRuntime(t, f)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "deployment visitor")
	}))
	cleanupIntegrationHTTPServer(t, target, f.owner)
	mode, protocol := controlv1.Anonymous, controlv1.ServiceProtocolHTTP
	address := strings.TrimPrefix(target.URL, "http://")
	applied, err := f.identity.routes.ApplyProjectConfiguration(t.Context(), "publication", controlv1.ApplyProjectConfigurationRequest{
		TeamId: pair.Team, Source: &testProjectSource, Deployment: "production", Via: &pair.Name,
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{"web": protocol},
		Configuration: controlv1.ProjectConfiguration{Settings: &controlv1.DeploymentSettings{}, Services: map[string]controlv1.ProjectServiceConfiguration{
			"web": {Target: address, Protocol: &protocol, Public: new(true), Http: &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: &mode}}},
		}},
	})
	if err != nil || applied.AssignmentId == nil || applied.Deployments == nil || len(*applied.Deployments) != 1 ||
		len(applied.Services) != 1 || applied.Services[0].ServiceId == nil {
		t.Fatal("push did not return the saved service and assignment", err)
	}
	check := func(id string, temporary bool, stop func() error) {
		t.Helper()
		var hostname string
		var number int64
		var ready time.Time
		if err := f.inspect.QueryRowContext(t.Context(), `SELECT e.hostname,r.run_number,r.ready_at
			FROM control.service_runs r JOIN control.service_endpoints e ON e.service_id=r.service_id
			WHERE r.service_id=$1 AND r.closed_at IS NULL AND r.state='ready' AND e.service_run_id IS NULL`, id).
			Scan(&hostname, &number, &ready); err != nil {
			t.Fatal(err)
		}
		waitForReadyPublisherConnections(t, f.inspect, id, number, 2)
		waitForIngressRoutingCurrent(t, f.inspect, 1)
		privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
			return !ingress.RoutingObservedAt().Before(ready), nil
		})
		response, body, err := visitor.requestURL(http.MethodGet, "https://"+hostname, nil)
		if err != nil || response.StatusCode != http.StatusOK || string(body) != "deployment visitor" {
			t.Fatal("authorized deployment publication did not carry visitor traffic", err)
		}
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		var deleted, enabled bool
		if err := f.inspect.QueryRowContext(t.Context(), `SELECT deleted_at IS NOT NULL, enabled FROM control.services WHERE id=$1`, id).Scan(&deleted, &enabled); err != nil {
			t.Fatal(err)
		}
		if deleted != temporary || !temporary && !enabled {
			t.Fatal("publication cleanup changed the wrong service lifetime", deleted, enabled)
		}
	}
	check(*applied.Services[0].ServiceId, false, serveAssignedPublisher(t, f, publisher, t.Context()))

	state, profile := publicationSignIn(t, f, filepath.Join(t.TempDir(), "state"))
	origin := f.controlConfig.ControlOrigin()
	native, err := adhoc.PrepareNamespace(t.Context(), state, profile, adhoc.NamespaceOptions{
		Server: origin, HTTPClient: &http.Client{Transport: f.publicHTTP.Transport},
	})
	if err != nil {
		t.Fatal(err)
	}
	invocation, err := opaqueid.New(opaqueid.InvocationPrefix)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := adhoc.Prepare(t.Context(), adhoc.Options{
		Publisher: native, State: profile, ControlURL: origin, InvocationID: invocation,
		Target: target.URL, AccessMode: mode, RequirePostQuantum: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	prepared.Config.RelayQUIC, prepared.Config.RelayWebSocket = f.connectors()
	handle := startOwnedIntegrationPublisher(t, f.owner, prepared.Config, nil)
	waitForPublisherReady(t, handle)
	check(prepared.Service.Id, true, func() error {
		stopIntegrationPublisher(t, handle)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		return prepared.Cleanup(ctx)
	})
}
