package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/observability"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

func TestIngressRTTCloseDoesNotWaitForUnusedTLS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const host = "ingress.example.test"
		ca := newTestCertificateAuthority(t)
		material := ca.issue(t, host)
		rawServer, rawClient := net.Pipe()
		defer rawServer.Close()
		defer rawClient.Close()
		source := newConnectionListener(rawServer.LocalAddr())
		defer source.Close()
		runtime, err := (&daemon{}).newIngressRTT(t.Context(), ingressSettings{
			rttURL: "https://" + host, ingressPoolID: "ingress-a", rttConnections: 4, rttSourceConnections: 2,
		}, ingressRuntimeConfig{listener: source, ingressID: "ingress-test"}, "run", nil, &ingress.Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer runtime.Close()
		if err := runtime.install(ingressv1.IngressRTTCertificate{
			Origin: runtime.origin, Hostname: host, IngressPoolId: "ingress-a",
			CertificatePem: string(material.certificatePEM), PrivateKeyPem: string(material.privateKeyPEM), NotAfter: material.leaf.NotAfter,
		}); err != nil {
			t.Fatal(err)
		}
		served := make(chan error, 1)
		go func() { served <- runtime.server.Serve(tls.NewListener(runtime.listener, runtime.server.TLSConfig)) }()
		go runtime.listener.Enqueue(rawServer)
		client := tls.Client(rawClient, &tls.Config{RootCAs: ca.roots, ServerName: host, MinVersion: tls.VersionTLS13})
		if err := client.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		// an unfinished request owns no measurement. the peer does not read
		// tls close notifications, just like a stalled pre-request socket.
		if _, err := io.WriteString(client, "G"); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		start := time.Now()
		if err := runtime.Close(); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("unused measurement TLS consumed shutdown time: %s", elapsed)
		}
		<-served
	})
}

func (w *wiringControl) GetIngressRTTCertificate(context.Context, ingressv1.IngressID, ingressv1.GetIngressRTTCertificateParams) (ingressv1.IngressRTTCertificate, error) {
	return ingressv1.IngressRTTCertificate{}, nil
}

func TestIngressCertificateRejectsOtherScopesAndPreservesLastGood(t *testing.T) {
	const host = "ingress.example.test"
	ca := newTestCertificateAuthority(t)
	first := ca.issue(t, host)
	r := &ingressRTTRuntime{origin: "https://" + host, host: host, pool: "ingress-a"}
	certificate := ingressv1.IngressRTTCertificate{
		Origin: r.origin, Hostname: r.host, IngressPoolId: r.pool,
		CertificatePem: string(first.certificatePEM), PrivateKeyPem: string(first.privateKeyPEM), NotAfter: first.leaf.NotAfter,
	}
	if err := r.install(certificate); err != nil {
		t.Fatal(err)
	}
	installed := r.certificate
	wide := ca.issue(t, host, "*."+host)
	for _, mutate := range []func(*ingressv1.IngressRTTCertificate){
		func(c *ingressv1.IngressRTTCertificate) { c.Origin = "https://other.example.test" },
		func(c *ingressv1.IngressRTTCertificate) { c.IngressPoolId = "other" },
		func(c *ingressv1.IngressRTTCertificate) { c.Hostname = "other.example.test" },
		func(c *ingressv1.IngressRTTCertificate) { c.NotAfter = c.NotAfter.Add(-1) },
		func(c *ingressv1.IngressRTTCertificate) { c.PrivateKeyPem = "invalid" },
		func(c *ingressv1.IngressRTTCertificate) {
			c.CertificatePem, c.PrivateKeyPem, c.NotAfter = string(wide.certificatePEM), string(wide.privateKeyPEM), wide.leaf.NotAfter
		},
	} {
		bad := certificate
		mutate(&bad)
		if r.install(bad) == nil || r.certificate != installed {
			t.Fatal("invalid material changed active certificate")
		}
	}
	next := ca.issue(t, host)
	certificate.CertificatePem, certificate.PrivateKeyPem, certificate.NotAfter = string(next.certificatePEM), string(next.privateKeyPEM), next.leaf.NotAfter
	if err := r.install(certificate); err != nil || r.certificate == installed {
		t.Fatal("renewal not installed", err)
	}
}

type rttWiringControl struct {
	wiringControl
	certificate ingressv1.IngressRTTCertificate
	requested   chan ingressv1.GetIngressRTTCertificateParams
	drained     chan struct{}
}

func (c *rttWiringControl) GetIngressRTTCertificate(_ context.Context, _ ingressv1.IngressID, p ingressv1.GetIngressRTTCertificateParams) (ingressv1.IngressRTTCertificate, error) {
	select {
	case c.requested <- p:
	default:
	}
	return c.certificate, nil
}

func (c *rttWiringControl) ReadIngressServices(context.Context, string, ingressv1.IngressLeaseIdentity) (ingressv1.IngressServices, error) {
	now := time.Now()
	return ingressv1.IngressServices{ObservedAt: now, ValidUntil: now.Add(time.Minute), Runs: []ingressv1.IngressServiceRun{}}, nil
}

func (c *rttWiringControl) DrainIngress(ctx context.Context, id ingressv1.IngressID, request ingressv1.IngressDrainRequest) (ingressv1.IngressLease, error) {
	lease, err := c.wiringControl.DrainIngress(ctx, id, request)
	if err == nil {
		close(c.drained)
	}
	return lease, err
}

func TestIngressRTTRuntimeServesMountedAndManagedCertificates(t *testing.T) {
	for _, mounted := range []bool{false, true} {
		t.Run(map[bool]string{false: "managed", true: "mounted"}[mounted], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			const host = "ingress.example.test"
			ca := newTestCertificateAuthority(t)
			material := ca.issue(t, host)
			control := &rttWiringControl{
				wiringControl: wiringControl{renewed: make(chan struct{})},
				certificate: ingressv1.IngressRTTCertificate{Origin: "https://" + host, Hostname: host, IngressPoolId: "ingress-a",
					CertificatePem: string(material.certificatePEM), PrivateKeyPem: string(material.privateKeyPEM), NotAfter: material.leaf.NotAfter},
				requested: make(chan ingressv1.GetIngressRTTCertificateParams, 8),
				drained:   make(chan struct{}),
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			lifetime, stop := context.WithCancel(context.WithoutCancel(ctx))
			t.Cleanup(stop)
			d := &daemon{ctx: lifetime, cancel: stop, componentDone: make(chan error, 1)}
			t.Cleanup(func() {
				if err := d.shutdown(time.Second); err != nil {
					t.Error(err)
				}
				select {
				case <-control.drained:
				default:
					t.Error("shutdown did not announce ingress drain")
				}
				if lifetime.Err() == nil {
					t.Error("ingress workers survived shutdown")
				}
			})
			metrics := observability.New("ingress")
			defer metrics.Shutdown(context.Background())
			config := daemonconfig.Config{IngressPoolID: "ingress-a", VisitorConnectionLimit: 16,
				LeaseRenewalInterval: time.Millisecond, ControlRetryInterval: time.Millisecond,
				IngressRTTURL: "https://" + host, IngressRTTConnectionLimit: 4, IngressRTTSourceConnectionLimit: 2}
			if mounted {
				directory := t.TempDir()
				config.IngressTLSCertificateFile, config.IngressTLSPrivateKeyFile = filepath.Join(directory, "certificate.pem"), filepath.Join(directory, "key.pem")
				if err := os.WriteFile(config.IngressTLSCertificateFile, material.certificatePEM, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(config.IngressTLSPrivateKeyFile, material.privateKeyPEM, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.startIngressRuntime(lifetime, ingressSettingsFrom(config), metrics, ingressRuntimeConfig{
				client: control, ingressID: "ingress-test", listener: listener, clusterSecret: "0123456789abcdef0123456789abcdef",
			}); err != nil {
				t.Fatal(err)
			}
			wiringServiceAwait(t, control.renewed)
			runtime := d.ingresses[0]
			privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
				runtime.rtt.mu.RLock()
				defer runtime.rtt.mu.RUnlock()
				return runtime.rtt.certificate != nil, nil
			})
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.roots, MinVersion: tls.VersionTLS13},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
				},
			}
			defer transport.CloseIdleConnections()
			options := &websocket.DialOptions{HTTPClient: &http.Client{Transport: transport}, Subprotocols: []string{ingress.RTTProtocol}}
			connection, _, err := websocket.Dial(ctx, "wss://"+host+ingress.RTTPath, options)
			if err != nil {
				t.Fatal("probe through the real ingress listener", err)
			}
			defer connection.CloseNow()
			_, payload, err := connection.Read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				IngressID    string  `json:"ingress_id"`
				IngressRunID string  `json:"ingress_run_id"`
				RTTMs        float64 `json:"rtt_ms"`
			}
			if err := json.Unmarshal(payload, &result); err != nil {
				t.Fatal(err)
			}
			if result.IngressID != "ingress-test" || result.IngressRunID != runtime.processRunID || result.RTTMs <= 0 {
				t.Fatal("probe did not identify the serving process", result)
			}
			if _, _, err := connection.Read(ctx); websocket.CloseStatus(err) != websocket.StatusNormalClosure {
				t.Fatal("probe retained its connection", err)
			}
			if mounted {
				if len(control.requested) != 0 {
					t.Fatal("mounted material requested a managed key")
				}
			} else {
				request := wiringServiceAwait(t, control.requested)
				if request.Origin != config.IngressRTTURL || request.IngressRunId != runtime.processRunID || request.IngressLeaseRevision != runtime.controller.Lease().IngressLeaseRevision {
					t.Fatal("managed delivery lost the current origin or lease")
				}
			}
			d.draining.Store(true)
			connection, response, err := websocket.Dial(ctx, "wss://"+host+ingress.RTTPath, options)
			if connection != nil {
				connection.CloseNow()
			}
			if err == nil || response == nil || response.StatusCode != http.StatusServiceUnavailable {
				t.Fatal("draining process accepted a new probe", err)
			}
			// caller cancellation starts shutdown; it must not clear the
			// process lease before shutdown can announce its drain.
			cancel()
			if d.ctx.Err() != nil || !runtime.controller.Ready(time.Now()) {
				t.Fatal("caller cancellation stopped ingress before its drain")
			}
		})
	}
}
