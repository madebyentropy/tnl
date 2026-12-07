package process_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ingressapi "github.com/madebyentropy/tnl/internal/control/api/private/ingress"
	"github.com/madebyentropy/tnl/internal/control/api/private/process"
	relayapi "github.com/madebyentropy/tnl/internal/control/api/private/relay"
	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming/tcpport"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	processv1 "github.com/madebyentropy/tnl/pkg/api/control/private/process/v1"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
)

const ingressKey = "test-ingress-enrollment-01234567890123456789"
const relayKey = "test-relay-enrollment-01234567890123456789"
const inventory = `[{"role":"ingress","region":"local","pool_id":"ingress-a","credential":"` + ingressKey + `"},
	{"role":"relay","service_id":"relay-a","region":"local","hostname":"relay-a.example.test","relay_address":"relay-a.example.test:443","credential":"` + relayKey + `"}]`

type ingressStore struct {
	ingressapi.Store
	registrations, renewals int
	certificatePool         string
}

func (s *ingressStore) GetIngressTransportCertificate(_ context.Context, origin string, _ state.IngressLeaseIdentity) (state.IngressTransportCertificate, error) {
	return state.IngressTransportCertificate{Origin: origin, IngressPoolID: s.certificatePool, Hostname: "ingress.example.test",
		CertificatePEM: []byte("test-certificate"), PrivateKeyPEM: []byte("test-private-key"), NotAfter: time.Now().Add(time.Hour)}, nil
}

func TestIngressCertificateDeliveryRequiresExactProcessAndPool(t *testing.T) {
	registry, err := process.Parse([]byte(inventory))
	if err != nil {
		t.Fatal(err)
	}
	store := &ingressStore{certificatePool: "ingress-a"}
	enrollment, err := process.NewHandler(registry, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := ingressapi.NewHandler(ingressapi.Config{Store: store, Processes: registry, LeaseDuration: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	registration := ingressv1.IngressRegistration{IngressId: "ingress-a", IngressRunId: "run-a", Region: "local",
		IngressPoolId: "ingress-a", ProtocolVersion: 1, ConnectionCapacity: 10, Https: true, ServicePortRanges: []ingressv1.ServicePortRange{}}
	credential := enroll(t, enrollment, ingressKey, processv1.IngressProcessEnrollment{Role: processv1.Ingress, Registration: registration})
	endpoint := "/internal/v1/ingresses/ingress-a/rtt-certificate?origin=https%3A%2F%2Fingress.example.test&ingress_run_id=run-a&ingress_lease_revision=1"
	call(t, handler, credential.Credential, http.MethodGet, endpoint, nil, http.StatusOK)
	call(t, handler, credential.Credential, http.MethodGet, strings.Replace(endpoint, "ingresses/ingress-a/", "ingresses/other/", 1), nil, http.StatusForbidden)
	call(t, handler, credential.Credential, http.MethodGet, strings.Replace(endpoint, "ingress_run_id=run-a", "ingress_run_id=other", 1), nil, http.StatusForbidden)
	store.certificatePool = "other"
	body := call(t, handler, credential.Credential, http.MethodGet, endpoint, nil, http.StatusForbidden)
	if bytes.Contains(body, []byte("test-private-key")) {
		t.Fatal("cross-pool denial exposed the certificate key")
	}
	call(t, handler, ingressKey, http.MethodGet, endpoint, nil, http.StatusUnauthorized)
}

func (s *ingressStore) ReadIngressServicePorts(context.Context, string) ([]tcpport.Range, error) {
	return []tcpport.Range{{First: 20000, Last: 20015}}, nil
}
func (s *ingressStore) RegisterIngress(context.Context, state.IngressRegistration, time.Time, time.Duration) (state.IngressLease, error) {
	s.registrations++
	return state.IngressLease{}, nil
}
func (s *ingressStore) RenewIngress(context.Context, state.IngressRenewal, time.Time, time.Duration) (state.IngressLease, error) {
	s.renewals++
	return state.IngressLease{}, nil
}

type relayStore struct {
	relayapi.Store
	registrations, renewals int
}

func (s *relayStore) RegisterRelay(context.Context, state.RelayRegistration, time.Time, time.Duration) (state.RelayLease, error) {
	s.registrations++
	return state.RelayLease{}, nil
}
func (s *relayStore) RenewRelay(context.Context, state.RelayRenewal, time.Time, time.Duration) (state.RelayLease, error) {
	s.renewals++
	return state.RelayLease{}, nil
}

func call(t *testing.T, h http.Handler, token, method, path string, body any, status int) []byte {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(data))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s: status %d, want %d: %s", method, path, w.Code, status, w.Body.String())
	}
	if status != 200 && strings.Contains(w.Body.String(), token) {
		t.Fatal("denial exposed a credential")
	}
	if w.Header().Get("Cache-Control") != "no-store" && strings.HasSuffix(path, "/enroll") {
		t.Fatal("enrollment may be cached")
	}
	return w.Body.Bytes()
}
func enroll(t *testing.T, h http.Handler, key string, body any) processv1.ProcessEnrollment {
	t.Helper()
	var result processv1.ProcessEnrollment
	data := call(t, h, key, http.MethodPost, "/internal/v1/processes/enroll", body, 200)
	if json.Unmarshal(data, &result) != nil || result.Credential == "" {
		t.Fatal("missing process credential")
	}
	return result
}

func TestEnrollmentIsRoleRunAndRegistrationBound(t *testing.T) {
	registry, err := process.Parse([]byte(inventory))
	if err != nil {
		t.Fatal(err)
	}
	ingressDB, relayDB := &ingressStore{}, &relayStore{}
	enrollment, err := process.NewHandler(registry, ingressDB, nil)
	if err != nil {
		t.Fatal(err)
	}
	ingress, err := ingressapi.NewHandler(ingressapi.Config{Store: ingressDB, Processes: registry, LeaseDuration: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	relay, err := relayapi.NewHandler(relayapi.Config{Store: relayDB, Processes: registry, LeaseDuration: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ingressRegistration := ingressv1.IngressRegistration{Region: "local", IngressId: "ingress-1", IngressRunId: "run-1",
		IngressPoolId: "ingress-a", ProtocolVersion: 1, ConnectionCapacity: 8, Https: true, ServicePortRanges: []ingressv1.ServicePortRange{}}
	relayRegistration := relayv1.RelayRegistration{Region: "local", RelayServiceId: "relay-a", RelayId: "relay-1", RelayRunId: "run-1",
		RelayAddress: "relay-a.example.test:443", TlsServerName: "relay-a.example.test", InternalRelayAddress: "10.0.0.1:9445",
		ConnectorAddress: "node-1.relay-a.example.test:443", ConnectorTlsServerName: "node-1.relay-a.example.test",
		PeerSigningPublicKey: new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), ProtocolVersion: 1, ConnectionCapacity: 8, StreamCapacity: 32, InternalNetworks: []string{}}
	ingressRequest := processv1.IngressProcessEnrollment{Role: processv1.Ingress, Registration: ingressRegistration}
	relayRequest := processv1.RelayProcessEnrollment{Role: processv1.Relay, Registration: relayRegistration}
	i := enroll(t, enrollment, ingressKey, ingressRequest)
	r := enroll(t, enrollment, relayKey, relayRequest)
	if ingressDB.registrations != 0 || relayDB.registrations != 0 {
		t.Fatal("enrollment registered a serving lease")
	}
	if len(i.ServicePortRanges) != 1 || i.ServicePortRanges[0].First != 20000 || len(r.ServicePortRanges) != 0 {
		t.Fatal("wrong startup port inventory")
	}
	if enroll(t, enrollment, relayKey, relayRequest).Credential != r.Credential {
		t.Fatal("uncertain retry changed process authority")
	}
	ingressRegistration.ServicePortRanges = i.ServicePortRanges
	call(t, ingress, i.Credential, "POST", "/internal/v1/ingresses/register", ingressRegistration, 200)
	call(t, relay, r.Credential, "POST", "/internal/v1/relays/register", relayRegistration, 200)
	for _, tc := range []struct {
		h           http.Handler
		token, path string
		body        any
	}{
		{ingress, ingressKey, "/internal/v1/ingresses/register", ingressRegistration},
		{relay, relayKey, "/internal/v1/relays/register", relayRegistration},
		{ingress, r.Credential, "/internal/v1/ingresses/register", ingressRegistration},
		{relay, i.Credential, "/internal/v1/relays/register", relayRegistration},
		{enrollment, i.Credential, "/internal/v1/processes/enroll", ingressRequest},
		{enrollment, r.Credential, "/internal/v1/processes/enroll", relayRequest},
	} {
		call(t, tc.h, tc.token, "POST", tc.path, tc.body, 401)
	}
	call(t, enrollment, ingressKey, "POST", "/internal/v1/processes/enroll", relayRequest, 403)
	call(t, enrollment, relayKey, "POST", "/internal/v1/processes/enroll", ingressRequest, 403)
	for _, change := range []func(*relayv1.RelayRegistration){
		func(v *relayv1.RelayRegistration) { v.RelayRunId = "run-2" },
		func(v *relayv1.RelayRegistration) { v.RelayId = "relay-2" },
		func(v *relayv1.RelayRegistration) { v.Region = "aws:us-west-1" },
		func(v *relayv1.RelayRegistration) { v.InternalRelayAddress = "10.0.0.2:9445" },
		func(v *relayv1.RelayRegistration) { v.ConnectionCapacity++ },
		func(v *relayv1.RelayRegistration) { v.PeerSigningPublicKey = nil },
		func(v *relayv1.RelayRegistration) { v.ConnectorAddress = "node-2.relay-a.example.test:443" },
	} {
		other := relayRegistration
		change(&other)
		call(t, relay, r.Credential, "POST", "/internal/v1/relays/register", other, 403)
	}
	for _, change := range []func(*ingressv1.IngressRegistration){
		func(v *ingressv1.IngressRegistration) { v.IngressRunId = "run-2" },
		func(v *ingressv1.IngressRegistration) { v.IngressId = "ingress-2" },
		func(v *ingressv1.IngressRegistration) { v.IngressPoolId = "ingress-b" },
		func(v *ingressv1.IngressRegistration) { v.Region = "aws:us-west-1" },
		func(v *ingressv1.IngressRegistration) { v.ConnectionCapacity++ },
		func(v *ingressv1.IngressRegistration) { v.Https = false },
		func(v *ingressv1.IngressRegistration) { v.ServicePortRanges = []ingressv1.ServicePortRange{} },
	} {
		other := ingressRegistration
		change(&other)
		call(t, ingress, i.Credential, "POST", "/internal/v1/ingresses/register", other, 403)
	}
	call(t, ingress, i.Credential, "GET", "/internal/v1/ingress-pools/ingress-b/ports", nil, 403)
	renew := relayv1.RelayRenewal{RelayServiceId: "relay-a", RelayId: "relay-1", RelayRunId: "run-1", RelayLeaseRevision: 1}
	call(t, relay, r.Credential, "POST", "/internal/v1/relays/relay-1/renew", renew, 200)
	renew.RelayRunId = "run-2"
	call(t, relay, r.Credential, "POST", "/internal/v1/relays/relay-1/renew", renew, 403)
	ir := ingressv1.IngressRenewal{IngressId: "ingress-1", IngressRunId: "run-1", IngressLeaseRevision: 1}
	call(t, ingress, i.Credential, "POST", "/internal/v1/ingresses/ingress-1/renew", ir, 200)
	ir.IngressRunId = "run-2"
	call(t, ingress, i.Credential, "POST", "/internal/v1/ingresses/ingress-1/renew", ir, 403)
	// every ingress operation rejects another run before touching the store.
	for _, path := range []string{
		"/internal/v1/ingresses/ingress-1/drain",
		"/internal/v1/ingresses/ingress-1/public-services/admit",
		"/internal/v1/ingresses/ingress-1/public-services/status",
		"/internal/v1/ingresses/ingress-1/public-services/promote",
		"/internal/v1/ingresses/ingress-1/public-services/close",
		"/internal/v1/ingresses/ingress-1/public-services/closed-runs",
		"/internal/v1/ingresses/ingress-1/service-recovery/1/observed",
	} {
		call(t, ingress, i.Credential, "POST", path,
			map[string]any{"ingress_run_id": "run-2", "ingress_lease_revision": 1}, 403)
	}
	call(t, ingress, i.Credential, "POST", "/internal/v1/ingresses/ingress-1/services",
		map[string]any{"ingress_run_id": "run-2", "ingress_lease_revision": 1}, 403)
	call(t, ingress, i.Credential, "POST", "/internal/v1/ingresses/ingress-1/service-observations?ingress_run_id=run-2&ingress_lease_revision=1", map[string]any{"events": []any{}}, 403)
	for _, token := range []string{r.Credential + "A", strings.Replace(r.Credential, "pc1.", "pc2.", 1), "pc1." + strings.Repeat("x", 2049)} {
		call(t, relay, token, "POST", "/internal/v1/relays/register", relayRegistration, 401)
	}
	if ingressDB.registrations != 1 || relayDB.registrations != 1 || ingressDB.renewals != 1 || relayDB.renewals != 1 {
		t.Fatal("denied operations reached the store")
	}
	// removing a key rejects its existing credentials, not just new enrollment.
	rotated, err := process.Parse([]byte(strings.Replace(inventory, relayKey, relayKey+"-rotated", 1)))
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := relayapi.NewHandler(relayapi.Config{Store: relayDB, Processes: rotated, LeaseDuration: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	call(t, replacement, r.Credential, "POST", "/internal/v1/relays/register", relayRegistration, 401)
}

func TestEnrollmentRejectsMixedAndUnknownFields(t *testing.T) {
	registry, err := process.Parse([]byte(inventory))
	if err != nil {
		t.Fatal(err)
	}
	h, err := process.NewHandler(registry, &ingressStore{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []json.RawMessage{
		json.RawMessage(`{"role":"ingress","registration":{},"relay":{}}`),
		json.RawMessage(`{"role":"ingress","registration":{"relay_id":"relay-1"}}`),
		json.RawMessage(`{"role":"ingress","registration":{},"enrollment":true}`),
	} {
		call(t, h, ingressKey, "POST", "/internal/v1/processes/enroll", body, 400)
	}
}
