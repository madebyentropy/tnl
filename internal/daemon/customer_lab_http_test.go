package daemon

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type labHTTP struct {
	ingress  *ingress.Server
	client   *http.Client
	target   string
	trust    controlv1.ProjectTargetTLS
	hits     atomic.Int64
	upgrades *publicUpgradeTarget
	samples  chan labResourceSample
}

type labHTTPServices struct {
	restricted, anonymous, token string
}

func newLabHTTP(t *testing.T, f *privateSeparatedFixture, host string, port int) *labHTTP {
	t.Helper()
	web := &labHTTP{}
	ca := newTestCertificateAuthority(t)
	const hostname = "web.fixture.test"
	if *labSamples > 0 {
		web.upgrades = newPublicUpgradeTarget(t)
		web.samples = make(chan labResourceSample, 1)
	}
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if web.samples != nil && r.Method == http.MethodPost && r.URL.Path == "/sample" && r.TLS.ServerName == f.controlConfig.ServerHostname() {
			web.sample(w, r)
			return
		}
		if r.TLS == nil || r.TLS.ServerName != hostname || r.Header.Get("Tnl-Visitor-Token") != "" {
			t.Error("target TLS or visitor credential isolation failed")
		}
		if web.upgrades != nil && r.Header.Get("Upgrade") != "" {
			web.upgrades.server.Config.Handler.ServeHTTP(w, r)
			return
		}
		web.hits.Add(1)
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	if err := target.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	target.Listener, target.TLS = listener, serviceRuntimeTLS(t, ca, hostname)
	if web.samples != nil {
		probe := serviceRuntimeTLS(t, f.certificateAuthority, f.controlConfig.ServerHostname())
		target.TLS.Certificates = append(target.TLS.Certificates, probe.Certificates...)
	}
	target.StartTLS()
	t.Cleanup(target.Close)
	web.target, web.trust = target.URL, serviceHTTPTestTargetTrust(hostname, string(ca.certificatePEM))
	web.ingress = startSeparatedPrivateIngress(t, f, 0, "quic", nil).ingresses[0].server
	transport := &http.Transport{
		DialContext:     workloadPublicEndpointDialer(t, web.ingress, 443),
		TLSClientConfig: f.visitorRoots.Clone(), DisableKeepAlives: true,
	}
	t.Cleanup(transport.CloseIdleConnections)
	web.client = &http.Client{Transport: transport, Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return web
}

func (web *labHTTP) declare(request *controlv1.ApplyProjectConfigurationRequest) {
	for _, name := range []string{"web", "www"} {
		service := controlv1.ProjectServiceConfiguration{
			Protocol: new(controlv1.ServiceProtocolHTTP), Public: new(true), Target: web.target, TargetTls: &web.trust,
		}
		if name == "www" {
			service.Http = &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: new(controlv1.Anonymous)}}
			if web.upgrades != nil {
				service.Traffic = &controlv1.TrafficSelection{Connections: new(4096)}
				service.Http.Limits = &controlv1.ProjectHTTPApplicationLimits{Concurrency: new(4096)}
			}
		}
		request.ServiceDeclarations[name] = *service.Protocol
		request.Configuration.Services[name] = service
	}
}

func (web *labHTTP) services(t *testing.T, f *privateSeparatedFixture, applied controlv1.AppliedProjectConfiguration) labHTTPServices {
	t.Helper()
	var services labHTTPServices
	for _, service := range applied.Services {
		if service.Service != "web" && service.Service != "www" {
			continue
		}
		if service.ServiceId == nil || service.Hostname == nil {
			t.Fatal("missing service identity or hostname", service.Service)
		}
		switch service.Service {
		case "web":
			token, err := f.identity.routes.CreateServiceHTTPGrant(t.Context(), *service.ServiceId, controlv1.CreateVisitorCredentialRequest{Kind: "token", ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			services.restricted, services.token = "https://"+*service.Hostname, token.Permission.VisitorToken
		case "www":
			services.anonymous = "https://" + *service.Hostname
		}
	}
	if services.restricted == "" || services.anonymous == "" || services.token == "" {
		t.Fatal("incomplete HTTP configuration")
	}
	return services
}

func (web *labHTTP) request(ctx context.Context, origin, path, token string, status int) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Tnl-Visitor-Token", token)
	}
	res, err := web.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil || res.StatusCode != status || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || status == http.StatusOK && string(body) != path {
		return fmt.Errorf("unexpected HTTPS response for %s: status=%d want=%d read=%v", path, res.StatusCode, status, err)
	}
	return nil
}

func (web *labHTTP) exercise(t *testing.T, services labHTTPServices, cold bool) {
	t.Helper()
	ctx := t.Context()
	if !cold {
		awaitServiceHTTPStatus(t, web.client, services.restricted, "Tnl-Visitor-Token", services.token, http.StatusOK)
	}
	before := web.hits.Load()
	n := 1
	if cold {
		n = 100
	}
	// every visitor uses a new socket. join all requests before checking the
	// target count so a retry or an unauthorized request cannot pass silently.
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	errs := make([]error, n)
	ready.Add(n)
	for i := range n {
		done.Go(func() {
			ready.Done()
			<-start
			origin, token := services.restricted, services.token
			if i%2 == 1 {
				origin, token = services.anonymous, ""
			}
			errs[i] = web.request(ctx, origin, "/request/"+strconv.Itoa(i), token, http.StatusOK)
		})
	}
	ready.Wait()
	began := time.Now()
	close(start)
	done.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("HTTPS visitor %d after %s (%d target hits): %v", i, time.Since(began), web.hits.Load()-before, err)
		}
	}
	t.Logf("%d simultaneous verified HTTPS requests completed in %s", n, time.Since(began))
	if err := web.request(ctx, services.restricted, "/denied", "", http.StatusForbidden); err != nil {
		t.Fatal(err)
	}
	if err := web.request(ctx, services.anonymous, "/anonymous", "", http.StatusOK); err != nil {
		t.Fatal(err)
	}
	if got := web.hits.Load() - before; got != int64(n+1) {
		t.Fatal("unexpected HTTP target request count", got)
	}
	t.Log("unauthenticated visitor denied on restricted service; anonymous sibling verified")
}

func TestIntegrationAssignedHTTPAccess(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	f := newServiceRuntimeFixture(t, false, nil)
	pair, runtime := pairedRuntime(t, f)
	web := newLabHTTP(t, f, "127.0.0.1", 0)
	request := controlv1.ApplyProjectConfigurationRequest{
		TeamId: pair.Team, Source: &testProjectSource, Deployment: "production", Via: &pair.Name,
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{},
		Configuration: controlv1.ProjectConfiguration{Settings: &controlv1.DeploymentSettings{}, Webhooks: map[string]controlv1.ProjectWebhook{},
			Services: map[string]controlv1.ProjectServiceConfiguration{}},
	}
	web.declare(&request)
	applied, err := f.identity.routes.ApplyProjectConfiguration(t.Context(), "lab", request)
	if err != nil {
		t.Fatal(err)
	}
	services := web.services(t, f, applied)
	startAssignedPublisher(t, f, runtime, &handoffProtection{}, nil)
	web.exercise(t, services, false)
}
