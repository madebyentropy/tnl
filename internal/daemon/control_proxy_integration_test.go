package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil/relayservices"

	clientAuth "github.com/madebyentropy/tnl/internal/client/auth"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/testutil/oidctest"
	"github.com/madebyentropy/tnl/internal/transport/proxyproto"
)

func TestIntegrationControlProxyDeviceBrowserFlow(t *testing.T) {
	testControlDeviceBrowserFlow(t, false)
}

func TestIntegrationPublicControlStaticHTTPS(t *testing.T) {
	testControlDeviceBrowserFlow(t, true)
}

func testControlDeviceBrowserFlow(t *testing.T, native bool) {
	databaseURL, _ := standaloneTestDatabase(t)
	owner := newRuntimeTopology(t)
	ca := newIntegrationTestCA(t)
	certificate := ca.issueServer(t, "control.proxy.test", owner)
	issuerCertificate := ca.issueServer(t, "localhost", owner)
	const origin = "https://control.proxy.test"
	issuer := binaryOIDCProvider(t, issuerCertificate, origin)
	acme := standaloneTestACMEServer(t, owner)
	listeners := runtimeListeners{control: serviceRuntimeListener(t, owner), privateControl: serviceRuntimeListener(t, owner), metrics: serviceRuntimeListener(t, owner)}
	cfg := splitTestConfig(daemonconfig.RoleControl, listeners.metrics.Addr().String())
	cfg.DatabaseURL, cfg.StorageKey = databaseURL, testStorageKey
	cfg.ProcessEnrollmentFile = relayservices.File(t, relayservices.New("relay-a", "local", "relay.example.test", "relay.example.test:443"))
	cfg.ServerDomain, cfg.ManagedDomain = "proxy.test", "apps.proxy.test"
	cfg.ControlListen, cfg.PrivateControlListen = listeners.control.Addr().String(), listeners.privateControl.Addr().String()
	cfg.ControlTLSCertificateFile, cfg.ControlTLSPrivateKeyFile = certificate.certificateFile, certificate.privateKeyFile
	cfg.ACMEDirectoryURL, cfg.ACMEEmail, cfg.ACMEAcceptTerms, cfg.ACMEProfile = acme.URL+"/directory", "operator@example.test", true, "tlsserver"
	cfg.AccessTokenLifetime, cfg.RefreshTokenLifetime = 5*time.Minute, time.Hour
	cfg.OIDCIssuer, cfg.OIDCClientID, cfg.OIDCClientSecret = issuer, "server", "fixture-secret"
	cfg.InitialAdministrators, cfg.InitialTeamOwners = []string{"developer"}, map[string]string{"local": "developer"}
	cfg.OIDCAdmissionFile = filepath.Join("..", "..", "development", "local", "oidc-admission.json")
	serviceTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.roots, MinVersion: tls.VersionTLS13}}
	owner.cleanupResource(t, serviceTransport.CloseIdleConnections)
	public := cfg.ControlListen
	var header []byte
	if native {
		cfg.ControlProxyMode = "proxy-v2"
		cfg.ControlTrustedProxies = []string{"127.0.0.1/32"}
		listeners.controlHTTP = serviceRuntimeListener(t, owner)
		cfg.ControlHTTPListen = listeners.controlHTTP.Addr().String()
		var err error
		header, err = proxyproto.Encode(proxyproto.Header{
			Source: netip.MustParseAddrPort("[2001:db8::1]:54321"), Destination: netip.MustParseAddrPort("[2001:db8::2]:443"),
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg.PublicControlCertificateFile, cfg.PublicControlKeyFile = certificate.certificateFile, certificate.privateKeyFile
	} else {
		controlProxy := serviceRuntimeListener(t, owner)
		public = controlProxy.Addr().String()
		secure, err := staticServerTLS(certificate.certificateFile, certificate.privateKeyFile)
		if err != nil {
			t.Fatal(err)
		}
		serveIntegrationControlProxy(t, owner, controlProxy, cfg.ControlListen, secure)
	}
	process := startIntegrationProcessWithOptions(t, cfg, integrationProcessOptions{owner: owner, listeners: listeners, acmeHTTPClient: acme.Client(), serviceHTTPClient: &http.Client{Transport: serviceTransport, Timeout: 10 * time.Second}})
	waitForProcessReady(t, process)
	if native {
		testPublicControlHTTP(t, cfg.ControlHTTPListen, header)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.roots, MinVersion: tls.VersionTLS13}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "control.proxy.test:443" {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, public)
			if err == nil && native {
				if _, err = conn.Write(header); err != nil {
					_ = conn.Close()
					return nil, err
				}
			}
			return conn, err
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	state, err := clientstate.Open(t.Context(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	auth := clientAuth.Config{Team: "local", ServerEndpoint: origin, State: state, HTTPClient: client, Diagnostics: io.Discard}
	operation, err := clientAuth.StartLogin(t.Context(), auth)
	if err != nil {
		t.Fatal(err)
	}
	if err := oidctest.Approve(t.Context(), client, operation.ApprovalURL); err != nil {
		t.Fatal(err)
	}
	if _, err := clientAuth.WaitLogin(t.Context(), auth, operation.ID, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	loggedIn, err := clientAuth.Authenticate(t.Context(), auth)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := loggedIn.Authority.IdentityContext(t.Context())
	if err != nil || identity.PersonalTeamId == "" {
		t.Fatalf("proxied OIDC identity missing: %v", err)
	}
	// public control never exposes the private API.
	response, err := client.Post(origin+"/internal/v1/ingresses/register", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("private API surfaced publicly: %d", response.StatusCode)
	}
}

func testPublicControlHTTP(t *testing.T, addr string, header []byte) {
	t.Helper()
	const local = "\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00"
	for _, tc := range []struct {
		header, host, path string
		status             int
		location           string
	}{
		{local, "10.74.0.1:443", "/ready", 204, ""},
		{string(header), "control.proxy.test", "/v1/discovery?x=1", 301, "https://control.proxy.test/v1/discovery?x=1"},
		{string(header), "wrong.test", "/v1/discovery", 400, ""},
	} {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, tc.header+"GET "+tc.path+" HTTP/1.1\r\nHost: "+tc.host+"\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != tc.status || response.Header.Get("Location") != tc.location {
			t.Fatalf("unexpected HTTP response for %s: %s", tc.path, response.Status)
		}
	}
}

func TestIntegrationPublicControlManagedHTTPS(t *testing.T) {
	url, _ := standaloneTestDatabase(t)
	owner := newRuntimeTopology(t)
	provider := newPrivateFixtureDNS(t, owner)
	pebble := startIntegrationPebble(t, 0, provider.address, owner)
	const host = "control.proxy.test"
	private := newIntegrationTestCA(t).issueServer(t, host, owner)
	enrollment := relayservices.File(t, relayservices.New("relay-a", "local", "relay.example.test", "relay.example.test:443"))
	start := func(client *http.Client) (*integrationProcess, string) {
		listeners := runtimeListeners{control: serviceRuntimeListener(t, owner), privateControl: serviceRuntimeListener(t, owner), metrics: serviceRuntimeListener(t, owner)}
		cfg := splitTestConfig(daemonconfig.RoleControl, listeners.metrics.Addr().String())
		cfg.StorageKey, cfg.DatabaseURL, cfg.ProcessEnrollmentFile = testStorageKey, url, enrollment
		cfg.ServerDomain, cfg.ManagedDomain = "proxy.test", "apps.proxy.test"
		cfg.ControlListen, cfg.PrivateControlListen = listeners.control.Addr().String(), listeners.privateControl.Addr().String()
		cfg.ControlTLSCertificateFile, cfg.ControlTLSPrivateKeyFile = private.certificateFile, private.privateKeyFile
		cfg.ACMEDirectoryURL, cfg.ACMEEmail, cfg.ACMEAcceptTerms, cfg.ACMEProfile = pebble.directoryURL, "ops@example.test", true, "tlsserver"
		cfg.Route53ServerZoneID, cfg.Route53Region, cfg.ControlProxyMode = "test-zone", "us-east-1", "direct-tls"
		cfg.AccessTokenLifetime, cfg.RefreshTokenLifetime = 5*time.Minute, time.Hour
		cfg.OIDCIssuer, cfg.OIDCClientID = "https://issuer.proxy.test", "server"
		return startIntegrationProcessWithOptions(t, cfg, integrationProcessOptions{owner: owner, listeners: listeners, dns: provider, acmeHTTPClient: client, serviceHTTPClient: http.DefaultClient}), cfg.ControlListen
	}
	public := func(addr string) string {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{RootCAs: pebble.roots, ServerName: host, MinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		state := conn.ConnectionState()
		if state.CurveID != tls.X25519MLKEM768 || len(state.PeerCertificates[0].DNSNames) != 1 || state.PeerCertificates[0].DNSNames[0] != host {
			t.Fatal("unexpected control TLS identity")
		}
		return state.PeerCertificates[0].SerialNumber.String()
	}
	first, a := start(pebble.httpClient)
	second, b := start(pebble.httpClient)
	waitForProcessReadyWithin(t, first, 90*time.Second)
	waitForProcessReadyWithin(t, second, 30*time.Second)
	serial := public(a)
	if public(b) != serial {
		t.Fatal("replicas installed different certificates")
	}
	provider.mu.Lock()
	values, ok := provider.txt["_acme-challenge."+host+"."]
	provider.mu.Unlock()
	if !ok || len(values) > 0 {
		t.Fatal("DNS-01 cleanup did not complete")
	}
	restarted, c := start(&http.Client{Transport: splitACMERoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, io.ErrUnexpectedEOF
	})})
	waitForProcessReady(t, restarted)
	if public(c) != serial {
		t.Fatal("replacement did not load the stored certificate during CA outage")
	}
}
