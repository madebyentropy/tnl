package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/proxy"
	"github.com/madebyentropy/tnl/internal/transport/proxyproto"
)

func TestPublicControlHTTPS(t *testing.T) {
	const host = "control.example.test"
	ca := newTestCertificateAuthority(t)
	source := &publicControlTLS{host: host}
	install := func(name string, now time.Time) error {
		material := ca.issue(t, name, "alias.example.test")
		pair, err := tls.X509KeyPair(material.certificatePEM, material.privateKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return source.install(pair, now)
	}
	if source.ready(time.Now()) || !errors.Is(install(host, time.Now().Add(24*time.Hour)), errPublicControlCertificate) || install("other.example.test", time.Now()) == nil {
		t.Fatal("missing, expired or wrong-host pair ready")
	}
	if err := install(host, time.Now()); err != nil {
		t.Fatal(err)
	}
	if source.ready(source.pair.Load().Leaf.NotAfter) {
		t.Fatal("expired pair ready")
	}
	for _, test := range []struct {
		mode    proxy.Mode
		address string
	}{
		{proxy.DirectTLS, "127.0.0.1"}, {proxy.ProxyV2, "192.0.2.8"}, {proxy.ProxyV2, "2001:db8::8"},
	} {
		t.Run(string(test.mode)+"/"+test.address, func(t *testing.T) {
			config := proxy.Config{Origin: "https://" + host, Mode: test.mode, TrustedPeers: []string{"127.0.0.1/32"}}
			handler, err := config.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ip, _, _ := net.SplitHostPort(r.RemoteAddr)
				if ip != test.address || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" || r.URL.Scheme != "https" || r.URL.Host != host {
					t.Error("incorrect control origin or client address")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listener, err := controlListener(raw, config, false)
			if err != nil {
				t.Fatal(err)
			}
			server := controlHTTPServer(handler, source.config())
			done := make(chan error, 1)
			go func() { done <- serveTLS(server, listener) }()
			t.Cleanup(func() {
				if err := errors.Join(server.Close(), <-done); err != nil {
					t.Error(err)
				}
			})
			dial := func(cfg *tls.Config, header bool) (*tls.Conn, error) {
				conn, err := net.DialTimeout("tcp", raw.Addr().String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if header {
					ip := netip.MustParseAddr(test.address)
					buf, err := proxyproto.Encode(proxyproto.Header{Source: netip.AddrPortFrom(ip, 54321), Destination: netip.AddrPortFrom(ip.Next(), 443)})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := conn.Write(buf); err != nil {
						t.Fatal(err)
					}
				}
				client := tls.Client(conn, cfg)
				if err := client.HandshakeContext(t.Context()); err != nil {
					_ = conn.Close()
					return nil, err
				}
				return client, nil
			}
			cfg := &tls.Config{RootCAs: ca.roots, ServerName: host, ClientSessionCache: tls.NewLRUClientSessionCache(4)}
			v2 := test.mode == proxy.ProxyV2
			for _, resume := range []bool{false, true} {
				conn, err := dial(cfg, v2)
				if err != nil {
					t.Fatal(err)
				}
				if state := conn.ConnectionState(); state.DidResume != resume || state.CurveID != tls.X25519MLKEM768 || state.Version != tls.VersionTLS13 {
					t.Fatal("wrong TLS policy or resumption")
				}
				if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\nForwarded: for=ignored\r\nX-Forwarded-For: 192.0.2.33\r\nConnection: close\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				response, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatal(err)
				}
				_ = response.Body.Close()
				_ = conn.Close()
				if response.StatusCode != http.StatusNoContent {
					t.Fatal(response.Status)
				}
			}
			classical := cfg.Clone()
			classical.CurvePreferences = []tls.CurveID{tls.X25519}
			old := cfg.Clone()
			old.MaxVersion = tls.VersionTLS12
			wrongName := cfg.Clone()
			wrongName.ServerName = "alias.example.test"
			for _, bad := range []*tls.Config{classical, old, wrongName} {
				if conn, err := dial(bad, v2); err == nil {
					_ = conn.Close()
					t.Fatal("accepted unsupported handshake")
				}
			}
			if v2 {
				if conn, err := dial(cfg, false); err == nil {
					_ = conn.Close()
					t.Fatal("accepted missing PROXY header")
				}
			}
		})
	}
}

func TestPublicControlProxyTrust(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	l, err := controlListener(raw, proxy.Config{Mode: proxy.ProxyV2, TrustedPeers: []string{"192.0.2.0/24"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			_ = c.Close()
		}
		done <- err
	}()
	dialer := net.Dialer{Timeout: time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, err := dialer.DialContext(ctx, "tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("untrusted peer admitted", err)
	}
	_ = l.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatal("peer stopped listener", err)
	}
}
