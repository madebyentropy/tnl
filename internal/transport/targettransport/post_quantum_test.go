package targettransport

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
)

func TestTargetTLSResumptionRetainsFreshPreferredAgreement(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0,tlssecpmlkem=0")
	for _, classical := range []bool{false, true} {
		t.Run(map[bool]string{false: "strict", true: "classical allowed"}[classical], func(t *testing.T) {
			observations := make(chan tls.ConnectionState, 2)
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observations <- *r.TLS
				_, _ = w.Write([]byte("ok"))
			}))
			target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
			target.StartTLS()
			defer target.Close()
			cache := tls.NewLRUClientSessionCache(8)
			verification := &tls.Config{
				RootCAs:    target.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
				ServerName: "example.com", ClientSessionCache: cache,
				// neither caller preferences nor process defaults may weaken policy.
				CurvePreferences: []tls.CurveID{tls.X25519}, NextProtos: []string{"caller-owned"},
			}
			transport := Transport{Protocol: config.ProtocolHTTP, TLS: verification, Security: config.TargetSecurity{AllowClassicalTLS: classical}}
			for round := range 2 {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", target.Listener.Addr().String())
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				secured, err := transport.Handshake(ctx, raw)
				if err != nil {
					_ = raw.Close()
					cancel()
					t.Fatal(err)
				}
				_, err = io.WriteString(secured, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
				if err == nil {
					var response *http.Response
					response, err = http.ReadResponse(bufio.NewReader(secured), nil)
					if err == nil {
						_, err = io.Copy(io.Discard, response.Body)
						_ = response.Body.Close()
					}
				}
				_ = secured.Close()
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				state := <-observations
				if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || state.DidResume != (round == 1) {
					t.Fatalf("round=%d version=%x group=%s resumed=%t", round, state.Version, state.CurveID, state.DidResume)
				}
			}
			if verification.ClientSessionCache != cache || !reflect.DeepEqual(verification.CurvePreferences, []tls.CurveID{tls.X25519}) ||
				!reflect.DeepEqual(verification.NextProtos, []string{"caller-owned"}) || verification.SessionTicketsDisabled {
				t.Fatal("target policy replaced caller-owned session settings")
			}
		})
	}
}

func TestTargetTLSRequiresFreshHybridAgreementBeforeCredentials(t *testing.T) {
	source := httptest.NewTLSServer(nil)
	defer source.Close()
	certificate := source.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(source.Certificate())
	for _, test := range []struct {
		name      string
		group     tls.CurveID
		version   uint16
		exception bool
		wrongName bool
		untrusted bool
		accepted  bool
	}{
		{"hybrid", tls.X25519MLKEM768, tls.VersionTLS13, false, false, false, true},
		{"classical refused", tls.X25519, tls.VersionTLS13, false, false, false, false},
		{"tls12 refused", tls.X25519, tls.VersionTLS12, false, false, false, false},
		{"classical exception", tls.X25519, tls.VersionTLS13, true, false, false, true},
		{"tls12 exception refused", tls.X25519, tls.VersionTLS12, true, false, false, false},
		{"strict wrong hostname", tls.X25519MLKEM768, tls.VersionTLS13, false, true, false, false},
		{"strict untrusted certificate", tls.X25519MLKEM768, tls.VersionTLS13, false, false, true, false},
		{"exception wrong hostname", tls.X25519, tls.VersionTLS13, true, true, false, false},
		{"exception untrusted certificate", tls.X25519, tls.VersionTLS13, true, false, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			name := source.Certificate().DNSNames[0]
			if test.wrongName {
				name = "wrong.target.example"
			}
			verification := &tls.Config{RootCAs: roots, ServerName: name,
				ClientSessionCache: tls.NewLRUClientSessionCache(8)}
			if test.untrusted {
				verification.RootCAs = x509.NewCertPool()
			}
			before := verification.Clone()
			transport := Transport{Protocol: config.ProtocolTCP, TLS: verification,
				Security: config.TargetSecurity{AllowClassicalTLS: test.exception}}
			for range 2 {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				type observation struct {
					state tls.ConnectionState
					bytes int
				}
				observed := make(chan observation, 1)
				go func() {
					raw, err := listener.Accept()
					if err != nil {
						observed <- observation{}
						return
					}
					defer raw.Close()
					_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
					secured := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate},
						MinVersion: test.version, MaxVersion: test.version, CurvePreferences: []tls.CurveID{test.group}})
					if err := secured.Handshake(); err != nil {
						observed <- observation{}
						return
					}
					var credential [1]byte
					n, _ := io.ReadFull(secured, credential[:])
					observed <- observation{state: secured.ConnectionState(), bytes: n}
				}()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				secured, err := transport.Handshake(ctx, raw)
				if test.accepted {
					if err != nil {
						_ = raw.Close()
						cancel()
						t.Fatal(err)
					}
					if _, err := secured.Write([]byte{'c'}); err != nil {
						_ = raw.Close()
						cancel()
						t.Fatal(err)
					}
				} else if err == nil {
					_ = raw.Close()
					cancel()
					t.Fatal("target outside approved encryption or identity policy was accepted")
				}
				_ = raw.Close()
				result := <-observed
				cancel()
				if test.accepted {
					if result.bytes != 1 || result.state.CurveID != test.group || result.state.Version != test.version {
						t.Fatal("target lost its negotiated facts or fresh agreement", result)
					}
				} else if result.bytes != 0 {
					t.Fatal("refused target received credentials", result.bytes)
				}
			}
			if !reflect.DeepEqual(verification.CurvePreferences, before.CurvePreferences) ||
				verification.MinVersion != before.MinVersion || verification.MaxVersion != before.MaxVersion ||
				verification.ClientSessionCache != before.ClientSessionCache {
				t.Fatal("target negotiation mutated caller-owned TLS settings")
			}
		})
	}
}

type peerFixture struct {
	peer net.Addr
}

func (c peerFixture) RemoteAddr() net.Addr           { return c.peer }
func (peerFixture) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (peerFixture) Read([]byte) (int, error)         { return 0, errors.New("unexpected target read") }
func (peerFixture) Write([]byte) (int, error)        { return 0, errors.New("unexpected target write") }
func (peerFixture) Close() error                     { return nil }
func (peerFixture) SetDeadline(time.Time) error      { return nil }
func (peerFixture) SetReadDeadline(time.Time) error  { return nil }
func (peerFixture) SetWriteDeadline(time.Time) error { return nil }

func TestPlaintextTargetRequiresActualLocalPeerOrSeparateException(t *testing.T) {
	for _, test := range []struct {
		name  string
		peer  net.Addr
		local bool
	}{
		{"loopback", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, true},
		{"ipv6 loopback", &net.TCPAddr{IP: net.ParseIP("::1")}, true},
		{"mapped loopback", &net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1")}, true},
		{"unix socket", &net.UnixAddr{Name: "local.sock", Net: "unix"}, true},
		{"private network", &net.TCPAddr{IP: net.ParseIP("10.0.0.1")}, false},
		{"link local", &net.TCPAddr{IP: net.ParseIP("169.254.1.1")}, false},
		{"public network", &net.TCPAddr{IP: net.ParseIP("192.0.2.1")}, false},
		{"unknown peer", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, security := range []config.TargetSecurity{{}, {AllowClassicalTLS: true}, {AllowPlaintext: true}} {
				transport := Transport{Protocol: config.ProtocolTCP, Security: security}
				_, err := transport.Secure(t.Context(), peerFixture{peer: test.peer})
				if want := test.local || security.AllowPlaintext; (err == nil) != want {
					t.Fatal("plaintext peer bypassed the independent target exception", security, err)
				}
			}
		})
	}
}
