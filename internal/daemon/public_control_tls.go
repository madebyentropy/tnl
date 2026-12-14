package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/control/certificates"
	"github.com/madebyentropy/tnl/internal/control/dns"
	"github.com/madebyentropy/tnl/internal/control/proxy"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
	"github.com/madebyentropy/tnl/internal/transport/proxyproto"
)

type publicControlTLS struct {
	host string
	pair atomic.Pointer[tls.Certificate]
}

var errPublicControlCertificate = errors.New("public control HTTPS certificate is not ready")

func (s *publicControlTLS) install(pair tls.Certificate, now time.Time) error {
	if pair.Leaf == nil && len(pair.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return err
		}
		pair.Leaf = leaf
	}
	if pair.Leaf == nil || pair.Leaf.IsCA || now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return errPublicControlCertificate
	}
	if err := pair.Leaf.VerifyHostname(s.host); err != nil {
		return err
	}
	s.pair.Store(&pair)
	return nil
}

func (s *publicControlTLS) ready(now time.Time) bool {
	pair := s.pair.Load()
	return pair != nil && !now.Before(pair.Leaf.NotBefore) && now.Before(pair.Leaf.NotAfter)
}

func (s *publicControlTLS) config() *tls.Config {
	return tlspolicy.RequirePostQuantum(&tls.Config{
		// check the name and validity on resumed connections too.
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != s.host || !s.ready(time.Now()) {
				return nil, errPublicControlCertificate
			}
			return nil, nil
		},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.pair.Load(), nil
		},
	})
}

func (d *daemon) startPublicControlTLS(lifetime context.Context, cfg daemonconfig.Config, provider dns.ChallengeProvider, verifier dns.ChallengeVerifier, accountID string, accountReady <-chan struct{}, client *http.Client, metrics *observability.Metrics) error {
	source := &publicControlTLS{host: cfg.ServerHostname()}
	d.publicControlTLS = source
	metrics.RegisterPublicControlCertificate(func() time.Time {
		if pair := source.pair.Load(); pair != nil {
			return pair.Leaf.NotAfter
		}
		return time.Time{}
	})
	if cfg.PublicControlCertificateFile != "" {
		pair, err := tls.LoadX509KeyPair(cfg.PublicControlCertificateFile, cfg.PublicControlKeyFile)
		if err == nil {
			err = source.install(pair, time.Now())
		}
		if err != nil {
			return failure.Wrap("load public control HTTPS certificate", failure.ServerCertificateFailed, err)
		}
		return nil
	}
	orders, err := d.database.PublicControlCertificates(source.host)
	if err != nil {
		return err
	}
	manager, err := dns.NewControlChallengeManager(d.database, orders, provider, verifier, cfg.ServerDomain, cfg.Route53ServerZoneID)
	if err != nil {
		return err
	}
	manager.SetObserver(metrics)
	workerID, err := opaqueid.New(opaqueid.ControlCertificateWorkerPrefix)
	if err != nil {
		return err
	}
	worker, err := certificates.NewControlWorker(orders, certificates.InfrastructureConfig{
		WorkerID: workerID, AccountID: accountID, Profile: cfg.ACMEProfile, HTTPClient: client, DNSChallenges: manager, Observer: metrics,
	})
	if err != nil {
		return err
	}
	// existing material can serve immediately, even during a CA outage.
	d.start("refresh public control HTTPS", func() error {
		return d.refreshPublicControlTLS(lifetime, orders)
	})
	d.start("run public control certificate worker", func() error {
		return runAfterACMEAccount(lifetime, accountReady, func() error { return worker.Run(lifetime) })
	})
	return nil
}

func (d *daemon) refreshPublicControlTLS(ctx context.Context, orders *controlstate.PublicControlCertificates) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			read, cancel := context.WithTimeout(ctx, 5*time.Second)
			cert, key, err := orders.Installed(read)
			cancel()
			if err == nil && len(cert) > 0 {
				var pair tls.Certificate
				pair, err = tls.X509KeyPair(cert, key)
				if err == nil {
					err = d.publicControlTLS.install(pair, time.Now())
				}
			}
			if err != nil && ctx.Err() == nil {
				d.reportOperationalError(ctx, "refresh public control certificate", failure.ServerCertificateFailed, err)
			}
			if d.publicControlTLS.ready(time.Now().Add(time.Minute)) {
				timer.Reset(time.Minute)
			} else {
				timer.Reset(2 * time.Second)
			}
		}
	}
}

func controlListener(listener net.Listener, config proxy.Config, health bool) (net.Listener, error) {
	if config.Mode != proxy.ProxyV2 {
		return listener, nil
	}
	trusted, err := proxyproto.TrustedPeers(config.TrustedPeers)
	if err != nil {
		return nil, failure.Wrap("configure control proxy peers", failure.ServerConfigInvalid, err)
	}
	return proxyproto.RequireV2(listener, trusted, health), nil
}

func (d *daemon) startControlHTTP(ctx context.Context, cfg daemonconfig.Config, listener net.Listener) error {
	if listener == nil {
		var err error
		listener, err = net.Listen("tcp", cfg.ControlHTTPListen)
		if err != nil {
			return failure.Wrap("listen for control HTTP redirects", failure.ServerListenAddressInvalid, err)
		}
	}
	plain, err := controlListener(listener, cfg.ControlProxy(), true)
	if err != nil {
		return errors.Join(err, listener.Close())
	}
	d.controlRedirectListener = plain
	d.controlRedirectServer = controlHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/ready" {
			check, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if d.ready(check, cfg.Role, time.Now()) != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if (r.Host != cfg.ServerHostname() && r.Host != cfg.ServerHostname()+":80") || r.URL.Opaque != "" || r.URL.Path == "*" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", cfg.ControlOrigin()+r.URL.RequestURI())
		w.WriteHeader(http.StatusMovedPermanently)
	}), nil)
	d.start("serve control HTTP redirects", func() error {
		err := d.controlRedirectServer.Serve(plain)
		if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	})
	return nil
}
