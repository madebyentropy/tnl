package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/client/auth"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/tnl"
)

const portableDomain = "portable.example.test"

var (
	publisherWASMFile     = flag.String("tnl-publisher-wasm-fixture-file", "", "private actual Go/WASM publisher fixture descriptor")
	publisherWASMCommand  = flag.String("tnl-publisher-wasm-fixture-command", "", "actual Go/WASM publisher runner JSON argv; {fixture} expands to the private descriptor")
	publisherWASMDuration = flag.Duration("tnl-publisher-wasm-fixture-duration", 6*time.Minute, "maximum actual Go/WASM publisher fixture lifetime")
)

type publisherWASMDescriptor struct {
	Version              int                `json:"version"`
	Project              string             `json:"project"`
	Deployment           string             `json:"deployment"`
	Token                string             `json:"token"`
	Reference            string             `json:"reference"`
	ControlURL           string             `json:"control_url"`
	ControlDialAddress   string             `json:"control_dial_address"`
	ControlRootPEM       string             `json:"control_root_pem"`
	RelayRootPEM         string             `json:"relay_root_pem"`
	ServiceRootPEM       string             `json:"service_root_pem"`
	NamedURL             string             `json:"named_url"`
	RestrictedURL        string             `json:"restricted_url"`
	PrivateHost          string             `json:"private_host"`
	PublisherAliasParent string             `json:"publisher_alias_parent"`
	Relays               []wasmFixtureRelay `json:"relays"`
	SPKIPins             []string           `json:"spki_pins"`
	APIURL               string             `json:"api_url"`
	APIToken             string             `json:"api_token"`
	RunnerCertificate    string             `json:"runner_certificate_pem"`
	RunnerPrivateKeyPEM  string             `json:"runner_private_key_pem"`
	PostQuantumProbe     portableTLSProbe   `json:"post_quantum_probe"`
}

type publisherWASMObservation struct {
	PublisherIdentityID string `json:"publisher_identity_id"`
	LatestRunClosed     bool   `json:"latest_run_closed"`
	ServiceID           string `json:"service_id"`
	ServiceRunID        string `json:"service_run_id"`
	RunNumber           int64  `json:"run_number"`
	ActiveRuns          int    `json:"active_runs"`
	Deleted             bool   `json:"deleted"`
	Orders              int    `json:"orders"`
	Status              int    `json:"status"`
	Body                string `json:"body"`
	CertificateSHA256   string `json:"certificate_sha256"`
	SuppliedSHA256      string `json:"supplied_sha256"`
	PublisherRuntime    string `json:"publisher_runtime"`
}

// reuse PR1's separated control/relay topology, browser-addressable relay
// helpers and real ACME fixture. unlike portable owner unit tests, the external
// runner instantiates the packaged Go/WASM artifact; no publisher is injected.
func TestIntegrationPublisherWASMFixture(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	if *publisherWASMCommand == "" && *publisherWASMFile == "" {
		t.Skip("requires -tnl-publisher-wasm-fixture-command or -tnl-publisher-wasm-fixture-file")
	}
	if *publisherWASMDuration < time.Second || *publisherWASMDuration > 20*time.Minute {
		t.Fatal("-tnl-publisher-wasm-fixture-duration must be between 1s and 20m")
	}
	var argv []string
	if *publisherWASMCommand != "" {
		if err := json.Unmarshal([]byte(*publisherWASMCommand), &argv); err != nil || len(argv) == 0 || argv[0] == "" {
			t.Fatal("-tnl-publisher-wasm-fixture-command requires a nonempty JSON argument array")
		}
	}
	file := *publisherWASMFile
	if file == "" {
		directory := t.TempDir()
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		file = filepath.Join(directory, "publisher.json")
	}
	if err := validateWASMFixturePath(file); err != nil {
		t.Fatal(err)
	}
	// workerd measures time in whole milliseconds. make the first WSS round
	// trip span a clock tick: yamux's next sample is outside the 10s window.
	f, _, _, relays, pins := wasmFixtureRelays(t, 2*time.Millisecond)
	root := filepath.Join(t.TempDir(), "state")
	pair, _ := pairedRuntimeAt(t, f, root)
	domain := publisherCustomDomain(t, f, portableDomain)
	const canonical, parent = "exact." + portableDomain, "publishers.exact." + portableDomain
	ingress := startSeparatedPrivateIngress(t, f, 0, "wss", nil)
	mode, restricted, protocol := controlv1.Anonymous, controlv1.Restricted, controlv1.ServiceProtocolHTTP
	const project, deployment = "portable-publisher", "portable"
	applied, err := f.identity.routes.ApplyProjectConfiguration(t.Context(), project, controlv1.ApplyProjectConfigurationRequest{
		TeamId: f.identity.teamID, Source: &testProjectSource, Deployment: deployment, Via: &pair.Name,
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{"web": protocol, "restricted": protocol, "private": protocol, "exact": protocol},
		Configuration: controlv1.ProjectConfiguration{
			Settings: &controlv1.DeploymentSettings{DomainId: &domain},
			Services: map[string]controlv1.ProjectServiceConfiguration{
				"web":        {Target: "app", Protocol: &protocol, Public: new(true), Http: &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: &mode}}},
				"exact":      {Target: "app", Protocol: &protocol, Public: new(true), Hostname: new(canonical), PublisherAliasParent: new(parent), CertificateScope: new(parent), Http: &controlv1.ProjectServiceHTTP{ExposePath: new(true), Access: &controlv1.ProjectHTTPAccess{Mode: &mode}}},
				"restricted": {Target: "app", Protocol: &protocol, Public: new(true), Http: &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: &restricted}}},
				"private":    {Target: "app", Protocol: &protocol, Public: new(false)},
			},
		},
	})
	if err != nil || applied.AssignmentId == nil || applied.Deployments == nil || len(*applied.Deployments) != 1 {
		t.Fatal("apply portable publisher fixture", err)
	}
	request := controlv1.RegisterDeploymentCredentialRequest{
		ExpiresIn: 1200, DeploymentIds: new([]string{(*applied.Deployments)[0].Id}),
	}
	request.Permissions.Publish = &controlv1.DeploymentPublishSelection{
		Temporary: new(controlv1.TemporaryPublicationAnonymous),
	}
	selection := controlv1.DeploymentCredentialServiceSelection{"web", "private"}
	request.Permissions.Connect = &selection
	team, err := f.identity.authority.GetTeam(t.Context(), f.identity.teamID)
	if err != nil || team.DisplayName == "" {
		t.Fatal("read portable publisher team", err)
	}
	authorizer, err := tnl.NewAppAuthorizer(tnl.AppAuthorizerOptions{
		Project: team.DisplayName + "/" + project, Environment: deployment, Integration: pair.Name, StateDir: root,
	})
	if err != nil || authorizer.ControlURL() != f.controlConfig.ControlOrigin() || authorizer.Reference() != pair.Setup.Reference {
		t.Fatal("open paired app authorizer", err)
	}
	// the connector and temporary publication fixture cannot publish named apps.
	public, private, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	request.Name, request.PublicKey = "portable-client", base64.RawURLEncoding.EncodeToString(public)
	approval, err := f.identity.routes.RegisterDeploymentCredential(t.Context(), f.identity.teamID, project, request.Name, request)
	if err != nil {
		t.Fatal("register portable client", err)
	}
	token, err := (auth.DeploymentCredential{
		Version: 2, Algorithm: publisherproof.Algorithm, ControlURL: f.controlConfig.ControlOrigin(), Team: team.DisplayName,
		Approval: approval, PrivateKey: base64.RawURLEncoding.EncodeToString(private),
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	addresses := make(map[string]string)
	var privateHost string
	for _, service := range applied.Services {
		if service.ServiceId == nil {
			t.Fatal("publisher fixture omitted its saved service")
		}
		saved, err := f.identity.routes.GetService(t.Context(), *service.ServiceId)
		if err != nil || saved.Endpoint == nil || saved.Endpoint.Public != (service.Service != "private") {
			t.Fatal("publisher fixture saved the wrong endpoint reachability", err)
		}
		if !saved.Endpoint.Public {
			privateHost = saved.Endpoint.Hostname
			continue
		}
		addresses[service.Service] = "https://" + saved.Endpoint.Hostname
	}
	apiToken := wasmFixtureSecret(t)
	dial := workloadPublicEndpointDialer(t, ingress.ingresses[0].server, 443)
	transport := &http.Transport{Proxy: nil, TLSClientConfig: f.visitorRoots.Clone(), DialContext: dial}
	t.Cleanup(transport.CloseIdleConnections)
	visitor := &http.Client{
		Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	stopped := make(chan struct{})
	type relayRestart struct {
		id   string
		done chan struct{}
	}
	restarts := make(chan relayRestart)
	restart := func(ctx context.Context, id string) error {
		request := relayRestart{id: id, done: make(chan struct{})}
		select {
		case restarts <- request:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		select {
		case <-request.done:
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	api := newPublisherWASMAPI(t, f, apiToken, authorizer, visitor, stopped, ingress.ingresses[0], restart)
	leaf := api.TLS.Certificates[0]
	privateDER, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	pins = append(pins, base64.StdEncoding.EncodeToString(pin[:]))
	descriptor := publisherWASMDescriptor{
		Version: 2, Project: team.DisplayName + "/" + project, Deployment: deployment, Token: token, Reference: authorizer.Reference(),
		ControlURL: f.controlConfig.ControlOrigin(), ControlDialAddress: f.publicControlAddress,
		ControlRootPEM: string(f.certificateAuthority.certificatePEM), RelayRootPEM: string(f.certificateAuthority.certificatePEM),
		ServiceRootPEM: string(f.visitorRootPEM), NamedURL: addresses["web"], RestrictedURL: addresses["restricted"], PrivateHost: privateHost,
		PublisherAliasParent: parent,
		Relays:               relays, SPKIPins: pins, APIURL: strings.Replace(api.URL, "127.0.0.1", "localhost", 1), APIToken: apiToken,
		RunnerCertificate:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})),
		RunnerPrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})),
		PostQuantumProbe:    newPortableTLSProbe(t, serviceRuntimeTLS(t, f.certificateAuthority, "localhost")),
	}
	data, err := json.Marshal(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	output, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal("create private publisher fixture", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Error("remove private publisher fixture", err)
		}
	})
	_, writeErr := output.Write(data)
	if err := errors.Join(writeErr, output.Close()); err != nil {
		t.Fatal("write private publisher fixture", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), *publisherWASMDuration)
	defer cancel()
	wait := func(done <-chan struct{}) {
		for {
			select {
			case <-done:
				return
			case request := <-restarts:
				restartRebindingRelay(t, f, request.id)
				close(request.done)
			case <-ctx.Done():
				t.Fatal("actual Go/WASM publisher runner exceeded fixture lifetime", ctx.Err())
			}
		}
	}
	if len(argv) == 0 {
		t.Log("actual Go/WASM publisher fixture ready; credentials remain in the private descriptor")
		wait(stopped)
		return
	}
	for index := range argv {
		argv[index] = strings.ReplaceAll(argv[index], "{fixture}", file)
	}
	command := exec.Command(argv[0], argv[1:]...)
	command.Dir = integrationRepositoryRoot(t)
	command.Stdout, command.Stderr, command.Stdin = os.Stdout, os.Stderr, os.Stdin
	finish := isolateIntegrationCommand(t, command)
	owner, err := startOwnedCommand(command, finish)
	if err != nil {
		t.Fatal("start actual Go/WASM publisher runner", err)
	}
	t.Cleanup(func() {
		if err := owner.shutdown(5*time.Second, 5*time.Second); err != nil {
			t.Error("actual Go/WASM publisher runner cleanup", err)
		}
	})
	wait(owner.done)
	if err := owner.result(); err != nil {
		t.Fatal("actual Go/WASM publisher runner", err)
	}
}

func newPublisherWASMAPI(t *testing.T, f *privateSeparatedFixture, token string, authorizer *tnl.AppAuthorizer, visitor *http.Client, stopped chan struct{}, runtime *ingressRuntime, restart func(context.Context, string) error) *httptest.Server {
	t.Helper()
	fixtureHost := func(name string) bool {
		return strings.HasSuffix(name, "."+portableDomain) || strings.HasSuffix(name, "."+f.controlConfig.ManagedDomain)
	}
	routingObserved := runtime.server.RoutingObservedAt
	var stopOnce sync.Once
	pathHeaders := []string{"Tnl-Access-Path", "Tnl-Service-Run-Id", "Tnl-Visitor-Connection-Id", "Tnl-Ingress-Id", "Tnl-Ingress-Run-Id", "Tnl-Ingress-Region", "Tnl-Publisher-Rtt-Ms", "Tnl-Publisher-Rtt-Observed-At", "Tnl-Publisher-Version"}
	for _, direction := range []string{"To-Publisher", "From-Publisher"} {
		for _, field := range []string{"Delivery", "Delivery-Observed-At", "Relay-Service-Id", "Relay-Id", "Relay-Run-Id", "Relay-Region", "Publisher-Connection-Id", "Publisher-Connection-Slot", "Publisher-Connection-Assignment-Revision", "Ingress-Relay-Transport", "Ingress-Relay-Rtt-Ms", "Ingress-Relay-Rtt-Observed-At", "Relay-Publisher-Transport", "Relay-Publisher-Rtt-Ms", "Relay-Publisher-Rtt-Observed-At"} {
			pathHeaders = append(pathHeaders, "Tnl-"+direction+"-"+field)
		}
	}
	requestHeaders := append([]string{"Content-Type", "Origin", "X-Keepalive-Ready", "X-Keepalive-Release", "Tnl-Publisher-Transport"}, pathHeaders...)
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", strings.Join(append([]string{"X-Tnl-Fixture-Token", "X-Tnl-Fixture-URL"}, requestHeaders...), ", "))
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Expose-Headers", strings.Join(pathHeaders, ", "))
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Tnl-Fixture-Token")), []byte(token)) != 1 {
			http.Error(w, "fixture authentication required", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/authorize" && r.Method == http.MethodPost {
			registration, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			response, err := authorizer.Authorize(r.Context(), registration)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(response)
			return
		}
		if r.URL.Path == "/peer" {
			// browsers cannot use the in-process ingress dialer. this private
			// fixture hop retains the real visitor TLS, ingress, relay and
			// publisher path and accepts only this topology's service origins.
			address, err := url.Parse(r.Header.Get("X-Tnl-Fixture-URL"))
			if err != nil || address.Scheme != "https" || address.User != nil || address.Port() != "" ||
				address.Fragment != "" || !fixtureHost(address.Hostname()) ||
				len(address.String()) > 2048 || r.Method != http.MethodGet && r.Method != http.MethodPost {
				http.Error(w, "requires a fixture service request", http.StatusBadRequest)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			var incoming io.Reader
			if r.Method == http.MethodPost {
				incoming = http.MaxBytesReader(w, r.Body, 2<<20)
			}
			request, err := http.NewRequestWithContext(ctx, r.Method, address.String(), incoming)
			if err != nil {
				http.Error(w, "build peer fixture visitor", http.StatusBadRequest)
				return
			}
			for _, name := range requestHeaders {
				if values, present := r.Header[http.CanonicalHeaderKey(name)]; present {
					request.Header[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
				}
			}
			response, err := visitor.Do(request)
			if err != nil {
				http.Error(w, "peer fixture visitor failed", http.StatusBadGateway)
				return
			}
			defer response.Body.Close()
			w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
			for _, name := range pathHeaders {
				if value := response.Header.Get(name); value != "" {
					w.Header().Set(name, value)
				}
			}
			w.WriteHeader(response.StatusCode)
			_ = http.NewResponseController(w).Flush()
			body := io.LimitReader(response.Body, 4<<20+1)
			buffer := make([]byte, 32<<10)
			var copied int
			for {
				n, err := body.Read(buffer)
				copied += n
				if copied > 4<<20 {
					panic(http.ErrAbortHandler)
				}
				if n != 0 {
					if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
						return
					}
					_ = http.NewResponseController(w).Flush()
				}
				if err != nil {
					if !errors.Is(err, io.EOF) {
						panic(http.ErrAbortHandler)
					}
					return
				}
			}
		}
		if r.Method == http.MethodPost && r.URL.Path == "/shutdown" {
			stopOnce.Do(func() { close(stopped) })
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/observe" && r.URL.Path != "/exercise" && r.URL.Path != "/continuity" && r.URL.Path != "/drain" && r.URL.Path != "/unavailable" && r.URL.Path != "/state" && r.URL.Path != "/await-restartable" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			URL string `json:"url"`
		}
		if !decodeWASMFixtureRequest(w, r, &body) {
			return
		}
		address, err := url.Parse(body.URL)
		if err != nil || address.Scheme != "https" || address.User != nil || address.Port() != "" ||
			address.RawQuery != "" || address.Fragment != "" || address.Path != "" ||
			!fixtureHost(address.Hostname()) {
			http.Error(w, "requires an exact fixture service HTTPS origin", http.StatusBadRequest)
			return
		}
		timeout := 40 * time.Second
		if r.URL.Path == "/await-restartable" || r.URL.Path == "/continuity" {
			timeout = 150 * time.Second
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var result publisherWASMObservation
		var readyAt time.Time
		err = f.inspect.QueryRowContext(ctx, `
			SELECT service.id,COALESCE(endpoint.service_run_id,''),service.deleted_at IS NOT NULL,
				COALESCE((SELECT publisher_identity_id FROM control.service_runs WHERE service_id=service.id
				    AND (endpoint.service_run_id IS NULL OR id=endpoint.service_run_id) ORDER BY run_number DESC LIMIT 1),''),
				COALESCE((SELECT max(run_number) FROM control.service_runs WHERE service_id=service.id
				    AND (endpoint.service_run_id IS NULL OR id=endpoint.service_run_id)),0),
				COALESCE((SELECT closed_at IS NOT NULL FROM control.service_runs WHERE service_id=service.id
				    AND (endpoint.service_run_id IS NULL OR id=endpoint.service_run_id) ORDER BY run_number DESC LIMIT 1),false),
				(SELECT count(*) FROM control.service_runs WHERE service_id=service.id AND closed_at IS NULL AND publisher_expires_at>now()),
				(SELECT count(*) FROM control.acme_orders WHERE service_id=service.id),
				COALESCE((SELECT supplied_certificate_sha256 FROM control.service_runs WHERE id=endpoint.service_run_id),''),
				(SELECT COALESCE(max(ready_at),'epoch'::timestamptz) FROM control.service_runs WHERE service_id=service.id AND closed_at IS NULL)
			FROM control.services service
			JOIN control.service_endpoints endpoint ON endpoint.service_id=service.id
			WHERE endpoint.hostname=$1 AND service.team_id=$2
		`, address.Hostname(), f.identity.teamID).Scan(&result.ServiceID, &result.ServiceRunID, &result.Deleted, &result.PublisherIdentityID, &result.RunNumber, &result.LatestRunClosed, &result.ActiveRuns, &result.Orders, &result.SuppliedSHA256, &readyAt)
		if err != nil {
			http.Error(w, "observe saved fixture service", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/await-restartable" {
			// the runner has killed workerd. observe the original authority
			// deadline; never shorten a live run lease or forge a replacement.
			ticker := time.NewTicker(50 * time.Millisecond)
			defer ticker.Stop()
			for {
				var current bool
				err := f.inspect.QueryRowContext(ctx, `SELECT EXISTS(
					SELECT 1 FROM control.service_runs
					WHERE service_id=$1 AND closed_at IS NULL AND publisher_expires_at>now()
				)`, result.ServiceID).Scan(&current)
				if err != nil {
					http.Error(w, "observe stopped runtime authority", http.StatusInternalServerError)
					return
				}
				if !current {
					break
				}
				select {
				case <-ctx.Done():
					http.Error(w, "stopped runtime authority did not expire", http.StatusGatewayTimeout)
					return
				case <-ticker.C:
				}
			}
		}
		if r.URL.Path == "/observe" || r.URL.Path == "/exercise" || r.URL.Path == "/continuity" || r.URL.Path == "/drain" || r.URL.Path == "/unavailable" {
			if r.URL.Path == "/unavailable" {
				readyAt = time.Now()
			}
			// publication readiness and ingress's background observation are
			// separate events. wait on that actual observation, not a sleep.
			ticker := time.NewTicker(20 * time.Millisecond)
			defer ticker.Stop()
			for routingObserved().Before(readyAt) {
				select {
				case <-ctx.Done():
					http.Error(w, "ingress did not observe ready publication", http.StatusGatewayTimeout)
					return
				case <-ticker.C:
				}
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, body.URL+"/probe", nil)
			if err != nil {
				http.Error(w, "build fixture visitor", http.StatusInternalServerError)
				return
			}
			response, err := visitor.Do(request)
			if err != nil {
				if r.URL.Path == "/unavailable" {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(result)
					return
				}
				http.Error(w, "verified public visitor failed", http.StatusBadGateway)
				return
			}
			content, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
			closeErr := response.Body.Close()
			if readErr != nil || closeErr != nil || len(content) > 8192 ||
				response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
				http.Error(w, "verified public visitor response failed", http.StatusBadGateway)
				return
			}
			fingerprint := sha256.Sum256(response.TLS.PeerCertificates[0].Raw)
			result.Status, result.Body = response.StatusCode, string(content)
			result.CertificateSHA256 = hex.EncodeToString(fingerprint[:])
			result.PublisherRuntime = response.Header.Get("X-Publisher-Runtime")
			if r.URL.Path == "/exercise" {
				if err := exercisePublisherWASMPublicStream(ctx, visitor, body.URL); err != nil {
					t.Logf("portable public exercise failed: %v", err)
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
			}
			if r.URL.Path == "/continuity" {
				if err := exercisePublisherWASMPeerContinuity(ctx, f, runtime, visitor, body.URL, restart); err != nil {
					t.Logf("portable peer continuity failed: %v", err)
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				t.Log("portable public response retained one application stream through relay A loss, A repair, and relay B loss")
			}
			if r.URL.Path == "/drain" {
				// the workerd runner stops the publication and releases this
				// accepted response through a separate administrative request.
				request, err := http.NewRequestWithContext(ctx, http.MethodGet, body.URL+"/stream", nil)
				if err != nil {
					http.Error(w, "build public drain request", http.StatusInternalServerError)
					return
				}
				stream, err := visitor.Do(request)
				if err != nil {
					http.Error(w, "open public drain response", http.StatusBadGateway)
					return
				}
				content, readErr := io.ReadAll(io.LimitReader(stream.Body, 32))
				closeErr := stream.Body.Close()
				if stream.StatusCode != http.StatusOK || readErr != nil || closeErr != nil || string(content) != "first\nlast\n" {
					http.Error(w, "planned drain truncated the public response", http.StatusBadGateway)
					return
				}
				result.Body = string(content)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	}))
	api.TLS = serviceRuntimeTLS(t, f.certificateAuthority, "localhost")
	api.Config.ReadTimeout, api.Config.WriteTimeout = 10*time.Second, 160*time.Second
	api.StartTLS()
	t.Cleanup(func() { api.CloseClientConnections(); api.Close() })
	return api
}

func exercisePublisherWASMPublicStream(ctx context.Context, visitor *http.Client, origin string) error {
	if err := exercisePublisherWASMPath(ctx, visitor, origin); err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/stream", nil)
	if err != nil {
		return errors.New("build public stream request")
	}
	stream, err := visitor.Do(request)
	if err != nil {
		return errors.New("open public stream")
	}
	defer stream.Body.Close()
	first := make([]byte, len("first\n"))
	if _, err := io.ReadFull(stream.Body, first); err != nil || string(first) != "first\n" {
		return errors.New("public first chunk was not streamed")
	}
	release, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/release", nil)
	if err != nil {
		return errors.New("build public release request")
	}
	released, err := visitor.Do(release)
	if err != nil {
		return errors.New("release public stream from another request")
	}
	_, _ = io.Copy(io.Discard, released.Body)
	_ = released.Body.Close()
	tail, err := io.ReadAll(io.LimitReader(stream.Body, 32))
	if err != nil || string(tail) != "last\n" {
		return errors.New("public streamed response tail changed")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cancelRequest, err := http.NewRequestWithContext(cancelCtx, http.MethodGet, origin+"/cancel", nil)
	if err != nil {
		return errors.New("build public cancel request")
	}
	held, err := visitor.Do(cancelRequest)
	if err != nil {
		return errors.New("open public cancel stream")
	}
	defer held.Body.Close()
	first = make([]byte, len("cancel-ready\n"))
	if _, err := io.ReadFull(held.Body, first); err != nil || string(first) != "cancel-ready\n" {
		return errors.New("public cancel stream did not reach handler")
	}
	cancel()
	_ = held.Body.Close()
	observation, done := context.WithTimeout(ctx, 10*time.Second)
	defer done()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		request, err := http.NewRequestWithContext(observation, http.MethodGet, origin+"/evidence", nil)
		if err != nil {
			return errors.New("build public cancellation observation")
		}
		response, err := visitor.Do(request)
		if err != nil {
			return errors.New("observe public cancellation")
		}
		var evidence struct {
			Canceled       bool `json:"canceled"`
			RequestAborted bool `json:"requestAborted"`
		}
		err = json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&evidence)
		_ = response.Body.Close()
		if err != nil {
			return errors.New("decode public cancellation observation")
		}
		if evidence.Canceled && evidence.RequestAborted {
			return nil
		}
		select {
		case <-observation.Done():
			return errors.New("public cancellation did not reach the Go/WASM handler")
		case <-ticker.C:
		}
	}
}

func exercisePublisherWASMPath(parent context.Context, visitor *http.Client, origin string) (err error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var missing []string
	defer func() {
		if err != nil && ctx.Err() != nil && len(missing) > 0 {
			err = fmt.Errorf("last portable HTTP observation lacked %s: %w", strings.Join(missing, ", "), err)
		}
	}()
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/network-path", nil)
		if err != nil {
			return err
		}
		request.Header.Set("Tnl-Visitor-Connection-Id", "forged")
		request.Header.Set("Tnl-Access-Path", "connector")
		request.Header.Set("Tnl-From-Publisher-Delivery", "direct")
		request.Header.Set("Connection", "Tnl-Visitor-Connection-Id, Tnl-From-Publisher-Delivery")
		request.Header.Set("Traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01")
		response, err := visitor.Do(request)
		if err != nil {
			return err
		}
		var headers map[string]string
		err = json.NewDecoder(io.LimitReader(response.Body, 16384)).Decode(&headers)
		err = errors.Join(err, response.Body.Close())
		if err != nil || response.StatusCode != http.StatusOK {
			return errors.New("portable HTTP handler did not return raw network path headers")
		}
		missing, err = missingPublisherPathEvidence(headers, "public", request.Header.Get("Traceparent"), "wss")
		if err != nil {
			return err
		}
		if len(missing) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
