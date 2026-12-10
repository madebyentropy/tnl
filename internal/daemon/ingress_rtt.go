package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/security/certificateidentity"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

type ingressRTTRuntime struct {
	origin, pool, host, id string
	listener               *connectionListener
	server                 *http.Server
	handler                *ingress.RTTHandler
	static                 bool
	mu                     sync.RWMutex
	certificate            *tls.Certificate
	connections            map[net.Conn]struct{}
	closed                 bool
}

func readMountedCertificate(cert, key string) ([2]string, error) {
	var result [2]string
	a, err := os.ReadFile(cert)
	if err != nil {
		return result, err
	}
	b, err := os.ReadFile(key)
	if err != nil {
		return result, err
	}
	return [2]string{string(a), string(b)}, nil
}

func (r *ingressRTTRuntime) install(c ingressv1.IngressRTTCertificate) error {
	if c.Origin != r.origin || c.IngressPoolId != r.pool || c.Hostname != r.host {
		return errors.New("ingress certificate scope mismatch")
	}
	pair, err := tls.X509KeyPair([]byte(c.CertificatePem), []byte(c.PrivateKeyPem))
	if err != nil || len(pair.Certificate) == 0 {
		return errors.New("invalid ingress certificate key pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !slices.Equal(leaf.DNSNames, []string{r.host}) || leaf.IsCA ||
		!certificateidentity.DNSNamesOnly(leaf.Extensions, leaf.DNSNames) ||
		!leaf.NotAfter.Equal(c.NotAfter) || !leaf.NotAfter.After(time.Now()) || leaf.NotBefore.After(time.Now()) {
		return errors.New("ingress certificate must authorize only its exact infrastructure hostname")
	}
	pair.Leaf = leaf
	r.mu.Lock()
	r.certificate = &pair
	r.mu.Unlock()
	return nil
}

func (d *daemon) newIngressRTT(ctx context.Context, settings ingressSettings, config ingressRuntimeConfig, run string, controller *ingress.Controller, target *ingress.Config) (*ingressRTTRuntime, error) {
	u, err := naming.ParseInfrastructureOrigin(settings.rttURL)
	if err != nil {
		return nil, errors.New("invalid ingress measurement origin")
	}
	r := &ingressRTTRuntime{origin: settings.rttURL, pool: string(settings.ingressPoolID), host: u.Hostname(), id: config.ingressID}
	var observeCapacity func(string)
	if target.Metrics != nil {
		observeCapacity = target.Metrics.IncCapacityRejection
	}
	r.handler, err = ingress.NewRTTHandler(ctx, ingress.RTTConfig{
		Hostname: r.host, IngressID: config.ingressID, IngressRunID: run, Region: settings.region,
		Connections: settings.rttConnections, SourceConnections: settings.rttSourceConnections,
		Ready:           func() bool { return !d.draining.Load() && controller.Ready(time.Now()) },
		ObserveCapacity: observeCapacity,
	})
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		r.mu.RLock()
		defer r.mu.RUnlock()
		if hello.ServerName != r.host || r.certificate == nil || !r.certificate.Leaf.NotAfter.After(time.Now()) {
			return nil, errors.New("ingress measurement certificate unavailable")
		}
		return r.certificate, nil
	}}
	if settings.rttCertificateFile != "" {
		certPEM, err := readMountedCertificate(settings.rttCertificateFile, settings.rttPrivateKeyFile)
		if err != nil {
			_ = r.handler.Close()
			return nil, err
		}
		pair, err := tls.X509KeyPair([]byte(certPEM[0]), []byte(certPEM[1]))
		if err != nil {
			_ = r.handler.Close()
			return nil, err
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			_ = r.handler.Close()
			return nil, err
		}
		// mounted material is subject to the same exact-hostname scope.
		if err := r.install(ingressv1.IngressRTTCertificate{Origin: r.origin, IngressPoolId: r.pool, Hostname: r.host, CertificatePem: certPEM[0], PrivateKeyPem: certPEM[1], NotAfter: leaf.NotAfter}); err != nil {
			_ = r.handler.Close()
			return nil, err
		}
		r.static = true
	}
	r.listener = newConnectionListener(config.listener.Addr())
	r.server = &http.Server{Handler: r.handler, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
		TLSConfig: tlsConfig, BaseContext: func(net.Listener) context.Context { return ctx }, ConnState: r.observeConnection}
	target.RTTHostname, target.HandleRTT, target.MaxRTTConnections = r.host, r.listener.Enqueue, settings.rttConnections
	return r, nil
}

func (r *ingressRTTRuntime) start(d *daemon, ctx context.Context, client ingressRuntimeControl, controller *ingress.Controller) {
	d.start("serve ingress measurements", func() error {
		err := r.server.Serve(tls.NewListener(r.listener, r.server.TLSConfig))
		if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	})
	if !r.static {
		d.start("refresh ingress measurement certificate", func() error {
			budget := operatorlog.NewBudget(1, 1)
			for {
				lease := controller.Lease()
				if lease.IngressLeaseRevision > 0 && controller.Ready(time.Now()) {
					operation, cancel := context.WithTimeout(ctx, 5*time.Second)
					cert, err := client.GetIngressRTTCertificate(operation, r.id, ingressv1.GetIngressRTTCertificateParams{
						Origin: r.origin, IngressRunId: lease.IngressRunId, IngressLeaseRevision: lease.IngressLeaseRevision,
					})
					if err == nil {
						err = r.install(cert)
					}
					cancel()
					// unavailable material keeps only this optional endpoint unready.
					// normal visitor traffic and its existing certificates are untouched.
					var problem *serverhttp.ProblemError
					if err != nil && ctx.Err() == nil && !(errors.As(err, &problem) && problem.Status == http.StatusNotFound) {
						if _, allowed := budget.Take(ctx, observability.IngressEarlyClose); allowed {
							d.reportOperationalError(ctx, "refresh ingress measurement certificate", failure.ServerCertificateFailed, err)
						}
					}
				}
				timer := time.NewTimer(5 * time.Second)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
			}
		})
	}
}

func (r *ingressRTTRuntime) observeConnection(connection net.Conn, state http.ConnState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch state {
	case http.StateNew:
		if r.closed {
			_ = closeHTTPConnection(connection)
			return
		}
		if r.connections == nil {
			r.connections = make(map[net.Conn]struct{})
		}
		r.connections[connection] = struct{}{}
	case http.StateClosed, http.StateHijacked:
		delete(r.connections, connection)
	}
}

func (r *ingressRTTRuntime) Close() error {
	r.mu.Lock()
	r.closed = true
	var result error
	// measurement HTTP has no requests to drain. abort raw sockets before
	// net/http can wait for a stalled peer to read TLS close notifications.
	// hijacked measurement sockets are closed and joined by the handler.
	for connection := range r.connections {
		result = errors.Join(result, closeHTTPConnection(connection))
		delete(r.connections, connection)
	}
	r.mu.Unlock()
	return errors.Join(result, r.listener.Close(), r.server.Close(), r.handler.Close())
}
