package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

type portableTLSProbe struct {
	Address        string `json:"address"`
	ObservationURL string `json:"observation_url"`
}

type portableTLSObservation struct {
	Code          string        `json:"code"`
	OfferedGroups []tls.CurveID `json:"offered_groups"`
	HTTPAdmitted  bool          `json:"http_admitted"`
	Version       uint16        `json:"version"`
	Curve         tls.CurveID   `json:"curve"`
}

// probe the host's outer TLS before starting credential-bearing SDK operations.
// a host error alone is not evidence of missing hybrid support: the runner must
// also observe the production WSS acceptor's typed failure and offered groups.
func newPortableTLSProbe(t *testing.T, trust *tls.Config) portableTLSProbe {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var observation portableTLSObservation
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		select {
		case <-done:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(observation)
		case <-ctx.Done():
			w.WriteHeader(http.StatusServiceUnavailable)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		api.Close()
		<-done
	})
	go func() {
		defer func() {
			if len(observation.OfferedGroups) > 0 {
				t.Logf("portable outer TLS: code=%s offered=%v http_admitted=%t version=%x curve=%s",
					observation.Code, observation.OfferedGroups, observation.HTTPAdmitted, observation.Version, observation.Curve)
			}
			close(done)
		}()
		connection, err := listener.Accept()
		if err != nil {
			observation.Code = "accept_failed"
			return
		}
		defer connection.Close()
		setup, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		config := trust.Clone()
		previous := config.GetConfigForClient
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			observation.OfferedGroups = slices.Clone(hello.SupportedCurves)
			if previous != nil {
				return previous(hello)
			}
			return nil, nil
		}
		session, err := muxsession.AcceptWebSocket(setup, connection, config, muxsession.WebSocketConfig{})
		if err != nil {
			var failure *muxsession.WebSocketError
			if errors.As(err, &failure) {
				observation.Code = failure.Code
			} else {
				observation.Code = "setup_failed"
			}
			return
		}
		defer session.Close()
		state := session.(muxsession.AcceptedPeer).TLSConnectionState()
		observation.Code = "connected"
		observation.HTTPAdmitted = true
		observation.Version, observation.Curve = state.Version, state.CurveID
	}()
	return portableTLSProbe{Address: listener.Addr().String(), ObservationURL: api.URL}
}

func TestPortableTLSProbe(t *testing.T) {
	t.Run("unused", func(t *testing.T) {
		certificate := visitorfixture.Certificate(t, "localhost")
		newPortableTLSProbe(t, &tls.Config{Certificates: []tls.Certificate{certificate}})
		// selecting only Chrome never uses the workerd probe. cleanup still
		// cancels and joins its blocked accept without inventing a result.
	})
	for _, hybrid := range []bool{false, true} {
		name := "classical"
		if hybrid {
			name = "hybrid"
		}
		t.Run(name, func(t *testing.T) {
			certificate := visitorfixture.Certificate(t, "localhost")
			probe := newPortableTLSProbe(t, &tls.Config{Certificates: []tls.Certificate{certificate}})
			roots := x509.NewCertPool()
			leaf, err := x509.ParseCertificate(certificate.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			roots.AddCert(leaf)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if hybrid {
				session, err := (muxsession.WebSocketConnector{TLSConfig: &tls.Config{RootCAs: roots}}).Connect(ctx, muxsession.Endpoint{
					Address: probe.Address, ServerName: "localhost",
				})
				if err != nil {
					t.Fatal(err)
				}
				defer session.Close()
			} else {
				dialer := tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.X25519}}}
				connection, err := dialer.DialContext(ctx, "tcp", probe.Address)
				if connection != nil {
					_ = connection.Close()
				}
				if err == nil {
					t.Fatal("classical peer reached the preflight HTTP listener")
				}
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, probe.ObservationURL, nil)
			if err != nil {
				t.Fatal(err)
			}
			client := http.Client{Transport: &http.Transport{Proxy: nil}}
			defer client.CloseIdleConnections()
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			var observation portableTLSObservation
			if err := json.NewDecoder(response.Body).Decode(&observation); err != nil {
				t.Fatal(err)
			}
			if hybrid {
				if observation.Code != "connected" || !observation.HTTPAdmitted ||
					observation.Version != tls.VersionTLS13 || observation.Curve != tls.X25519MLKEM768 {
					t.Fatalf("hybrid observation: %+v", observation)
				}
			} else if observation.Code != "tls_failed" || observation.HTTPAdmitted ||
				!slices.Contains(observation.OfferedGroups, tls.X25519) ||
				slices.Contains(observation.OfferedGroups, tls.X25519MLKEM768) {
				t.Fatalf("classical observation: %+v", observation)
			}
		})
	}
}
