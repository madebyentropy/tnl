// package deploymentdiscovery supplies local signed control/AWS HTTPS boundaries and
// a verified EKS TLS target. no fixture reads ambient credentials or calls AWS.
package deploymentdiscovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	publisherdiscovery "github.com/madebyentropy/tnl/internal/publisher/target/discovery"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	serverhttp "github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/testutil/transporttest"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/miekg/dns"
)

const targetHostname = "cluster.local.example.test"
const controlURL = "https://control.example.test"

type Fixture struct {
	host             deployment.Host
	installation     integrationproof.Installation
	key              publisherproof.PublicKey
	Heartbeat        chan controlv1.ServiceRunHeartbeat
	RunClosed        chan struct{}
	TargetHandshake  chan struct{}
	DiscoveryStarted chan struct{}
	DiscoveryStopped chan struct{}
	Requests         atomic.Int32
	TargetHandshakes atomic.Int32
	Registrations    atomic.Int32
	Closes           atomic.Int32
	Block            atomic.Bool
	HoldPublication  atomic.Bool
	HoldCertificate  atomic.Bool
	mu               sync.Mutex
	assignment       controlv1.AssignedEnvironment
	lease            controlv1.IntegrationPublisherLease
	service          controlv1.Service
	setup            controlv1.ServiceRunSetup
	prepare          controlv1.ServiceRunPreparation
	provider         publisherdiscovery.AWS
	ca               []byte
	port             string
	started, stopped sync.Once
	proofs           map[string]bool
}

func New(t *testing.T) *Fixture {
	t.Helper()
	f := newTarget(t)
	f.start(t)
	return f
}

// RunSimulated keeps the native target and DNS listeners outside the bubble.
// only short-lived preflight connections cross it. signed control and AWS
// requests run over in-memory HTTPS on the publisher's clock.
func RunSimulated(t *testing.T, test func(*testing.T, *Fixture)) {
	t.Helper()
	f := newTarget(t)
	// initialize net's process-wide resolver state on the real clock.
	if hosts, err := net.DefaultResolver.LookupHost(t.Context(), targetHostname); err != nil || len(hosts) != 1 || hosts[0] != "127.0.0.1" {
		t.Fatal("fixture DNS did not resolve the target to loopback", hosts, err)
	}
	synctest.Test(t, func(t *testing.T) {
		f.start(t)
		// keep the watch's channels out of the process-wide region probe cache.
		f.assignment.Services[0].PreferredRegions = &[]string{"local"}
		test(t, f)
	})
}

func (f *Fixture) start(t *testing.T) {
	t.Helper()
	id := func(prefix string) string {
		value, err := opaqueid.New(prefix)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	serviceID, runID, grantID := id(opaqueid.ServicePrefix), id(opaqueid.ServiceRunPrefix), id(opaqueid.PublisherGrantPrefix)
	scope := controlv1.IntegrationPublisherAssignment{AssignmentId: id(opaqueid.IntegrationAssignmentPrefix), EnvironmentId: id("dpl_"), GrantId: grantID, Name: "production", Project: "shop"}
	member := controlv1.IntegrationPublisherLease{Team: "acme", TeamId: id(opaqueid.TeamPrefix), PublisherIdentityId: id(opaqueid.PublisherIdentityPrefix), KeyId: id(opaqueid.PublisherIdentityKeyPrefix), DisplayId: "p-abcdefghijkl", Assignments: []controlv1.IntegrationPublisherAssignment{scope}}
	f.lease = member
	f.Heartbeat = make(chan controlv1.ServiceRunHeartbeat, 16)
	f.RunClosed = make(chan struct{}, 1)
	f.DiscoveryStarted, f.DiscoveryStopped = make(chan struct{}), make(chan struct{})
	f.proofs = map[string]bool{}
	protocol := controlv1.ServiceProtocol("kubernetes")
	f.assignment = controlv1.AssignedEnvironment{AssignmentId: scope.AssignmentId, EnvironmentId: scope.EnvironmentId, Name: scope.Name, Project: scope.Project,
		Revision: 1, Services: []controlv1.DeploymentPublisherServiceAssignment{{Service: "cluster", ServiceId: serviceID, GrantId: grantID, TrustRevision: 1, Configuration: controlv1.ProjectServiceConfiguration{Protocol: &protocol, TargetDiscovery: &controlv1.ProjectTargetDiscovery{Type: controlv1.Eks, Region: "us-east-1", Cluster: new("production")}}}}}
	f.service = controlv1.Service{Id: serviceID, TeamId: member.TeamId, Name: "cluster", Protocol: protocol, Enabled: true, TrustRevision: 1, EndpointRevision: 1, PublisherPool: true, CreatedAt: time.Now(), Endpoint: &controlv1.ServiceEndpoint{Hostname: "managed.example.test", Port: 25443}}
	f.prepare = controlv1.ServiceRunPreparation{ServiceId: serviceID, ServiceRunId: runID, TeamId: member.TeamId, PublisherIdentityId: member.PublisherIdentityId, PublisherGrantId: grantID, PublisherKeyId: member.KeyId, RunNumber: 1, Hostname: f.service.Endpoint.Hostname, DomainId: id(opaqueid.DomainPrefix), ExpiresAt: time.Now().Add(time.Minute), CertificatePlan: &controlv1.CertificatePlan{CacheKey: "group-fixture", Scope: f.service.Endpoint.Hostname, Identifiers: []string{f.service.Endpoint.Hostname}, ChallengeMethod: controlv1.Dns01}}
	f.prepare.Traffic = controlv1.TrafficLimits{Connections: 32, Rate: 20, RatePerNs: int64(time.Second), Burst: 40, UploadBytes: 8 << 20, DownloadBytes: 16 << 20}
	f.setup = controlv1.ServiceRunSetup{ServiceId: serviceID, ServiceRunId: runID, RunNumber: 1, RunToken: "fixture-run"}
	f.prepare.RunToken = f.setup.RunToken
	f.setup.VisitorSourceKey = make([]byte, 32)
	if _, err := rand.Read(f.setup.VisitorSourceKey); err != nil {
		t.Fatal(err)
	}
	for slot := range 2 {
		f.setup.PublisherConnections = append(f.setup.PublisherConnections, controlv1.ConnectionAssignment{PublisherConnectionId: id(opaqueid.PublisherConnectionPrefix), ConnectionSlot: slot, ConnectionAssignmentRevision: 1, RelayServiceId: fmt.Sprintf("relay-%d", slot), RelayAddress: "127.0.0.1:1", TlsServerName: "relay.example.test", PublisherConnectionCredential: "fixture-connection", PublisherConnectionCredentialExpiresAt: time.Now().Add(time.Minute)})
	}
	control := transporttest.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }), visitorfixture.Certificate(t, "control.example.test"))
	f.host = deployment.Host{StateDir: filepath.Join(t.TempDir(), "state"), Name: "cloud", HTTPClient: control}
	if _, err := f.host.Pair(t.Context(), controlURL, member.Team, ""); err != nil {
		t.Fatal(err)
	}
	f.startAWS(t)
}

func (f *Fixture) Runtime(t *testing.T) deployment.IntegrationRuntime {
	t.Helper()
	r, err := f.host.Runtime(t.Context(), deployment.HostCertificates{})
	if err != nil {
		t.Fatal(err)
	}
	r.TargetDiscovery = f
	return r
}

func (f *Fixture) Installed(t *testing.T) installedjobs.Engine {
	t.Helper()
	original := http.DefaultTransport
	http.DefaultTransport = f.host.HTTPClient.Transport
	t.Cleanup(func() { http.DefaultTransport = original })
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry, err := installedjobs.Open(t.Context(), installedjobs.OpenOptions{Root: filepath.Join(parent, "registry"), User: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	if _, err := registry.InstallHost(t.Context(), f.host, deployment.HostCertificates{}, false); err != nil {
		t.Fatal(err)
	}
	return installedjobs.Engine{Registry: registry, TargetDiscovery: f, PollInterval: 5 * time.Millisecond}
}

func (f *Fixture) Assignment() controlv1.DeploymentPublisherServiceAssignment {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, _ := json.Marshal(f.assignment.Services[0])
	var result controlv1.DeploymentPublisherServiceAssignment
	_ = json.Unmarshal(data, &result)
	return result
}

func (f *Fixture) SetAssignment(assignment controlv1.DeploymentPublisherServiceAssignment) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assignment.Services[0] = assignment
	f.assignment.Revision++
}

func (f *Fixture) ChangeService(change func(*controlv1.Service)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.service)
}

func (f *Fixture) Discover(ctx context.Context, request publisherdiscovery.Request) (publisherdiscovery.ResolvedTarget, error) {
	f.Requests.Add(1)
	target, err := f.provider.Discover(ctx, request)
	if err != nil {
		return target, err
	}
	// EKS metadata requires port 443. redirect only the test dial port to an
	// unprivileged local listener, retaining its DNS name, CA, SNI and SDK checks.
	target.Address = net.JoinHostPort(target.ServerName, f.port)
	return target, nil
}

func write(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (f *Fixture) verify(t *testing.T, proof, scope, audience string) bool {
	t.Helper()
	m := f.lease
	assertion, err := publisherproof.Verify(proof, m.PublisherIdentityId, m.KeyId, scope, audience, f.key, time.Now())
	if err != nil || f.proofs[assertion.ID] {
		t.Error("publisher proof or replay boundary failed")
		return false
	}
	f.proofs[assertion.ID] = true
	return true
}

func (f *Fixture) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	hold := false
	defer func() {
		f.mu.Unlock()
		if hold {
			// publication waits without blocking signed control cleanup.
			// HTTP/1 disconnect detection starts only after the body is read.
			// a client that cancels during that read has already ended the wait.
			if _, err := io.Copy(io.Discard, r.Body); err == nil {
				<-r.Context().Done()
			}
			// returning would let net/http send an empty implicit HTTP 200
			// while the peer's response side may still be readable.
			panic(http.ErrAbortHandler)
		}
	}()
	if r.TLS == nil {
		t.Error("control request was not HTTPS")
		w.WriteHeader(400)
		return
	}
	const reference = "setup_0123456789abcdefghijkl"
	m := f.lease
	switch r.URL.Path {
	case "/v1/integration-setups":
		var req controlv1.IntegrationInstallation
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Team != m.Team || req.Spec.Name != f.host.Name {
			t.Error("wrong installation")
			w.WriteHeader(400)
			return
		}
		installation, err := integrationproof.VerifyHostInstallation(controlURL, req, time.Now())
		if err != nil {
			t.Error(err)
			w.WriteHeader(401)
			return
		}
		f.installation = installation
		write(w, controlv1.IntegrationReference{Reference: reference, SetupUrl: controlURL + "/setup/" + reference, ApproveBefore: time.Now().Add(time.Hour)})
	case "/v1/publisher/integrations":
		var req controlv1.IntegrationPublisherRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Reference != reference || req.App != nil {
			t.Error("unexpected registration")
			w.WriteHeader(400)
			return
		}
		pub, _, err := integrationproof.VerifyProcess(controlURL, req, time.Now())
		_, _, hostErr := integrationproof.VerifyHostPublisher(controlURL, req, pub, f.installation.ResourceID, time.Now())
		if err != nil || hostErr != nil || f.key != nil {
			t.Error("expected a single verified process", err, hostErr)
			w.WriteHeader(401)
			return
		}
		f.key = pub
		f.Registrations.Add(1)
		m.ExpiresAt = time.Now().Add(time.Minute)
		write(w, m)
	case "/v1/publisher/environment":
		if r.Header.Get("Authorization") != "Bearer fixture-service" || r.URL.RawQuery != "" {
			t.Error("assignment lacked its scoped token")
			w.WriteHeader(401)
			return
		}
		write(w, f.assignment)
	case "/v1/publisher-token":
		var request authorityv1.PublisherTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&request)
		if request.ClientId != m.PublisherIdentityId || request.GrantId != f.assignment.Services[0].GrantId || !f.verify(t, request.ClientAssertion, request.GrantId, controlURL+r.URL.Path) {
			w.WriteHeader(401)
			return
		}
		write(w, authorityv1.PublisherTokenResponse{AccessToken: "fixture-service", GrantId: request.GrantId, TokenType: "Bearer", ExpiresIn: 60})
	case "/v1/publisher/services/" + f.assignment.Services[0].ServiceId:
		if r.Header.Get("Authorization") != "Bearer fixture-service" {
			t.Error("saved service lacked scoped grant")
			w.WriteHeader(401)
			return
		}
		write(w, f.service)
	case "/v1/discovery":
		write(w, controlv1.ControlDiscovery{})
	case "/v1/services/" + f.service.Id + "/runs":
		var declaration controlv1.ServiceRunDeclaration
		_ = json.NewDecoder(r.Body).Decode(&declaration)
		if declaration.Protocol != f.service.Protocol || declaration.TrustRevision < 1 || declaration.TrustRevision != f.service.TrustRevision || declaration.TargetTls != nil {
			t.Error("discovered trust leaked into control declaration")
		}
		preparation := f.prepare
		preparation.IdempotencyKey = r.Header.Get("Idempotency-Key")
		write(w, preparation)
	case "/v1/services/" + f.service.Id + "/runs/" + f.setup.ServiceRunId + "/start":
		write(w, f.setup)
	case "/v1/services/" + f.service.Id + "/runs/" + f.setup.ServiceRunId:
		f.Closes.Add(1)
		w.WriteHeader(http.StatusNoContent)
		select {
		case f.RunClosed <- struct{}{}:
		default:
		}
	case "/v1/services/" + f.service.Id + "/runs/" + f.setup.ServiceRunId + "/renew":
		var health controlv1.ServiceRunHeartbeat
		_ = json.NewDecoder(r.Body).Decode(&health)
		select {
		case f.Heartbeat <- health:
		default:
		}
		if f.HoldPublication.Load() {
			hold = true
			return
		}
		// stop before relay admission: the fixture proves connector preparation and
		// real verified target preflight, without inventing a ready relay.
		serverhttp.WriteProblem(w, http.StatusServiceUnavailable, "unavailable", "fixture heartbeat boundary", "")
	default:
		if strings.HasSuffix(r.URL.Path, "/certificate-issuances") {
			if f.HoldPublication.Load() || f.HoldCertificate.Load() {
				hold = true
				return
			}
			serverhttp.WriteProblem(w, http.StatusServiceUnavailable, "unavailable", "fixture certificate boundary", "")
			return
		}
		t.Errorf("unexpected control operation %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func newTarget(t *testing.T) *Fixture {
	t.Helper()
	f := &Fixture{TargetHandshake: make(chan struct{}, 1)}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// the client verifies this certificate on either the real or synctest clock.
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{targetHostname}}
	der, err := x509.CreateCertificate(rand.Reader, root, root, public, key)
	if err != nil {
		t.Fatal(err)
	}
	f.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	_, f.port, _ = net.SplitHostPort(listener.Addr().String())
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.SetDeadline(time.Now().Add(time.Second))
			if connection.(*tls.Conn).HandshakeContext(t.Context()) == nil {
				f.TargetHandshakes.Add(1)
				select {
				case f.TargetHandshake <- struct{}{}:
				default:
				}
			}
			_ = connection.Close()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-joined })
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsServer := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(r)
		for _, question := range r.Question {
			if question.Name == targetHostname+"." && question.Qtype == dns.TypeA {
				rr, _ := dns.NewRR(question.Name + " 0 IN A 127.0.0.1")
				response.Answer = append(response.Answer, rr)
			}
		}
		_ = w.WriteMsg(response)
	})}
	go dnsServer.ActivateAndServe()
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", packet.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })
	return f
}

func (f *Fixture) startAWS(t *testing.T) {
	t.Helper()
	const endpoint = "https://aws.example.test"
	credential := aws.Credentials{AccessKeyID: "fixture-key", SecretAccessKey: "fixture-secret", SessionToken: "fixture-token"}
	client := transporttest.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		service := "eks"
		if r.Method == "POST" {
			service = "sts"
		}
		copy := r.Clone(r.Context())
		copy.Header = r.Header.Clone()
		copy.URL.Scheme, copy.URL.Host = "https", r.Host
		auth := copy.Header.Get("Authorization")
		_, signed, _ := strings.Cut(auth, "SignedHeaders=")
		signed, _, _ = strings.Cut(signed, ",")
		for header := range copy.Header {
			if !strings.Contains(";"+signed+";", ";"+strings.ToLower(header)+";") {
				copy.Header.Del(header)
			}
		}
		stamp, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		sum := sha256.Sum256(body)
		if err != nil || v4.NewSigner().SignHTTP(r.Context(), credential, copy, hex.EncodeToString(sum[:]), service, "us-east-1", stamp) != nil || copy.Header.Get("Authorization") != auth {
			t.Error("AWS SigV4 proof failed")
			w.WriteHeader(403)
			return
		}
		if service == "sts" {
			w.Header().Set("Content-Type", "text/xml")
			_, _ = io.WriteString(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:role/fixture</Arn><UserId>fixture</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`)
			return
		}
		f.started.Do(func() { close(f.DiscoveryStarted) })
		if f.Block.Load() {
			<-r.Context().Done()
			f.stopped.Do(func() { close(f.DiscoveryStopped) })
			return
		}
		cluster := strings.TrimPrefix(r.URL.Path, "/clusters/")
		if cluster == r.URL.Path {
			t.Error("not an exact DescribeCluster call")
			w.WriteHeader(400)
			return
		}
		write(w, map[string]any{"cluster": map[string]any{"name": cluster, "arn": "arn:aws:eks:us-east-1:123456789012:cluster/" + cluster, "createdAt": 1700000000.5, "status": "ACTIVE", "accessConfig": map[string]any{"authenticationMode": "API"}, "endpoint": "https://" + targetHostname, "certificateAuthority": map[string]any{"data": base64.StdEncoding.EncodeToString(f.ca)}}})
	}), visitorfixture.Certificate(t, "aws.example.test"))
	cfg := aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider(credential.AccessKeyID, credential.SecretAccessKey, credential.SessionToken), HTTPClient: client, RetryMaxAttempts: 1}
	clients := publisherdiscovery.Clients{EKS: eks.NewFromConfig(cfg, func(o *eks.Options) { o.BaseEndpoint = aws.String(endpoint) }), Caller: sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = aws.String(endpoint) })}
	f.provider = publisherdiscovery.AWS{Load: func(context.Context, string) (publisherdiscovery.Clients, error) { return clients, nil }}
}
