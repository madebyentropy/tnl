package state

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/madebyentropy/tnl/internal/testutil/certificatetest"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
)

func TestDatabaseTLSPolicyForDirectAndPooledConnections(t *testing.T) {
	for _, rawURL := range []string{
		"postgres://user:secret@database.example/tnl",
		"postgres://user:secret@database.example/tnl?sslmode=require",
		"postgres://user:secret@database.example/tnl?sslmode=verify-full",
		"postgres://user:secret@primary.example,backup.example/tnl",
		"postgres://user:secret@127.0.0.1/tnl?sslmode=verify-full",
	} {
		t.Run(rawURL, func(t *testing.T) {
			direct, err := parseDirectConfig(rawURL)
			if err != nil {
				t.Fatal(err)
			}
			pool, err := (PoolConfig{URL: rawURL}).pgxConfig()
			if err != nil {
				t.Fatal(err)
			}
			for _, config := range []*pgx.ConnConfig{direct, pool.ConnConfig} {
				trusts := []*tls.Config{config.TLSConfig}
				for _, fallback := range config.Fallbacks {
					trusts = append(trusts, fallback.TLSConfig)
				}
				for _, trust := range trusts {
					if trust == nil || trust.InsecureSkipVerify || trust.ServerName == "" ||
						trust.MinVersion != tls.VersionTLS13 || trust.MaxVersion != tls.VersionTLS13 ||
						!slices.Equal(trust.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) ||
						!trust.SessionTicketsDisabled || trust.ClientSessionCache != nil {
						t.Fatal("database connection lost verified hybrid policy")
					}
				}
				if config.AfterNetConnect == nil {
					t.Fatal("database connection lacks a pre-authentication check")
				}
			}
		})
	}
}

func TestDatabaseTLSRejectsWeakConnectionSettings(t *testing.T) {
	for _, query := range []string{
		"sslmode=disable", "sslmode=prefer", "sslmode=allow", "sslmode=verify-ca",
		"sslmode=verify-full&sslmode=disable", "ssl=false",
	} {
		rawURL := "postgres://user:private-password@database.example/tnl?" + query
		for _, parse := range []func() error{
			func() error { _, err := parseDirectConfig(rawURL); return err },
			func() error { _, err := (PoolConfig{URL: rawURL}).pgxConfig(); return err },
		} {
			err := parse()
			var problem *DatabaseTransportError
			if !errors.As(err, &problem) || strings.Contains(err.Error(), "private-password") {
				t.Fatalf("weak settings did not retain a safe transport failure: %v", err)
			}
		}
	}
	for _, host := range []string{"localhost", "127.0.0.1", "[::1]", "[::ffff:127.0.0.1]"} {
		config, err := parseDirectConfig("postgres://user:secret@" + host + "/tnl?sslmode=disable")
		if err != nil || config.TLSConfig != nil {
			t.Fatalf("loopback development connection: %v", err)
		}
	}
	for _, host := range []string{"localhost.example", "localhost.", "10.0.0.1", "[::]", "0.0.0.0"} {
		if _, err := parseDirectConfig("postgres://user:secret@" + host + "/tnl?sslmode=disable"); err == nil {
			t.Fatal("private or lookalike hostname gained the loopback exception", host)
		}
	}
}

func TestDatabaseTLSOverridesEnvironmentAndPreservesConfigIdentity(t *testing.T) {
	t.Setenv("PGSSLMODE", "disable")
	config, err := parseDirectConfig("postgres://user:secret@database.example/tnl")
	if err != nil {
		t.Fatal(err)
	}
	if config.TLSConfig == nil || config.TLSConfig.InsecureSkipVerify {
		t.Fatal("environment weakened the database policy")
	}
	trust := config.TLSConfig
	if err := configureDatabaseTLS(&config.Config); err != nil {
		t.Fatal(err)
	}
	if config.TLSConfig != trust {
		t.Fatal("TLS policy disconnected pgx's pointer-keyed certificate loader")
	}
	config, err = parseDirectConfig("postgres:///tnl?sslmode=disable&host=%2Fvar%2Frun%2Fpostgresql")
	if err != nil || config.TLSConfig != nil {
		t.Fatalf("Unix socket development connection: %v", err)
	}
	if _, err := parseDirectConfig("postgres://localhost/tnl?sslmode=disable&host=remote.example"); err == nil {
		t.Fatal("query host escaped the local plaintext restriction")
	}
}

func TestDatabaseTLSBeforeCredentialsAndOnReconnect(t *testing.T) {
	for _, pooled := range []bool{false, true} {
		for _, variant := range []string{"hybrid", "classical", "tls12", "wrong hostname", "untrusted certificate", "refuse tls"} {
			t.Run(fmt.Sprintf("pool=%t/%s", pooled, variant), func(t *testing.T) {
				certificate := visitorfixture.Certificate(t, "database.example.test")
				serverTLS := &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
				switch variant {
				case "classical":
					serverTLS.CurvePreferences = []tls.CurveID{tls.X25519}
				case "tls12":
					serverTLS.MinVersion, serverTLS.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				attempts := 1
				if pooled && variant == "hybrid" {
					attempts = 2
				}
				results := make(chan databaseTLSObservation, attempts)
				done := make(chan struct{})
				go func() {
					defer close(done)
					for range attempts {
						connection, err := listener.Accept()
						if err != nil {
							return
						}
						results <- observeDatabaseTLS(ctx, connection, serverTLS, variant == "refuse tls")
					}
				}()
				t.Cleanup(func() { cancel(); _ = listener.Close(); <-done })
				const connectionURL = "postgres://user:fixture-password@database.example.test/tnl"
				poolConfig, err := (PoolConfig{URL: connectionURL}).pgxConfig()
				if err != nil {
					t.Fatal(err)
				}
				config := poolConfig.ConnConfig
				if !pooled {
					config, err = parseDirectConfig(connectionURL)
					if err != nil {
						t.Fatal(err)
					}
				}
				config.TLSConfig.RootCAs = visitorfixture.Roots(t, certificate)
				if variant == "wrong hostname" {
					config.TLSConfig.ServerName = "another.example.test"
				} else if variant == "untrusted certificate" {
					config.TLSConfig.RootCAs = x509.NewCertPool()
				}
				config.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }
				config.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
				}
				var pool *pgxpool.Pool
				if pooled {
					pool, err = pgxpool.NewWithConfig(ctx, poolConfig)
					if err != nil {
						t.Fatal(err)
					}
					defer pool.Close()
				}
				for range attempts {
					var connectErr error
					if pool != nil {
						connection, err := pool.Acquire(ctx)
						connectErr = err
						if connection != nil {
							_ = connection.Conn().Close(ctx)
							connection.Release()
						}
					} else {
						connection, err := pgconn.ConnectConfig(ctx, &config.Config)
						connectErr = err
						if connection != nil {
							_ = connection.Close(ctx)
						}
					}
					var observation databaseTLSObservation
					select {
					case observation = <-results:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					if variant == "hybrid" {
						if connectErr != nil || observation.err != nil || !observation.credentials {
							t.Fatalf("hybrid PostgreSQL startup failed: client=%v server=%v credentials=%t", connectErr, observation.err, observation.credentials)
						}
					} else if connectErr == nil || observation.credentials {
						t.Fatalf("unsupported transport exposed PostgreSQL credentials: client=%v credentials=%t", connectErr, observation.credentials)
					}
				}
			})
		}
	}
}

func TestDatabaseTLSRetainsRotatingClientCertificates(t *testing.T) {
	now := time.Now()
	issuer := certificatetest.New(t, now)
	certificate := visitorfixture.Certificate(t, "database.example.test")
	certificateFile, keyFile := filepath.Join(t.TempDir(), "client.pem"), filepath.Join(t.TempDir(), "client.key")
	material := func() certificatetest.Material {
		return issuer.Issue(t, nil, now, now.Add(time.Hour), func(leaf *x509.Certificate) {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		})
	}
	first, second := material(), material()
	write := func(value certificatetest.Material) {
		t.Helper()
		if err := os.WriteFile(certificateFile, value.Chain, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyFile, value.Key, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(first)
	address, _ := url.Parse("postgres://user:fixture-password@database.example.test/tnl")
	parameters := address.Query()
	parameters.Set("sslcert", certificateFile)
	parameters.Set("sslkey", keyFile)
	parameters.Set("sslcertmode", "require")
	address.RawQuery = parameters.Encode()
	config, err := parseDirectConfig(address.String())
	if err != nil {
		t.Fatal(err)
	}
	config.TLSConfig.RootCAs = visitorfixture.Roots(t, certificate)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }
	config.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
	}
	for _, current := range []certificatetest.Material{first, second} {
		write(current)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
		serverTLS := &tls.Config{
			Certificates: []tls.Certificate{certificate}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: issuer.Roots,
			VerifyConnection: func(state tls.ConnectionState) error {
				if !bytes.Equal(state.PeerCertificates[0].Raw, current.Certificate.Certificate[0]) {
					return errors.New("pgx did not reload the current client certificate")
				}
				return nil
			},
		}
		done := make(chan databaseTLSObservation, 1)
		go func() {
			connection, err := listener.Accept()
			if err != nil {
				done <- databaseTLSObservation{err: err}
				return
			}
			done <- observeDatabaseTLS(ctx, connection, serverTLS, false)
		}()
		connection, connectErr := pgconn.ConnectConfig(ctx, &config.Config)
		if connection != nil {
			_ = connection.Close(ctx)
		}
		observation := <-done
		stop()
		cancel()
		if connectErr != nil || observation.err != nil || !observation.credentials {
			t.Fatalf("rotating certificate did not reach PostgreSQL: client=%v server=%v", connectErr, observation.err)
		}
	}
}

type databaseTLSObservation struct {
	credentials bool
	err         error
}

// this is only a PostgreSQL wire fixture, not a database. it requests a password
// after TLS so failures prove that neither startup nor credentials were exposed.
func observeDatabaseTLS(ctx context.Context, connection net.Conn, config *tls.Config, refuse bool) (result databaseTLSObservation) {
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	request := make([]byte, 8)
	if _, result.err = io.ReadFull(connection, request); result.err != nil {
		return result
	}
	if binary.BigEndian.Uint32(request) != 8 || binary.BigEndian.Uint32(request[4:]) != 80877103 {
		result.err = errors.New("missing PostgreSQL SSLRequest")
		return result
	}
	if refuse {
		_, result.err = connection.Write([]byte("N"))
		return result
	}
	if _, result.err = connection.Write([]byte("S")); result.err != nil {
		return result
	}
	secured := tls.Server(connection, config)
	if result.err = secured.HandshakeContext(ctx); result.err != nil {
		return result
	}
	state := secured.ConnectionState()
	if state.CurveID != tls.X25519MLKEM768 || state.DidResume {
		result.err = errors.New("PostgreSQL lost fresh hybrid keys")
		return result
	}
	backend := pgproto3.NewBackend(secured, secured)
	if _, result.err = backend.ReceiveStartupMessage(); result.err != nil {
		return result
	}
	result.credentials = true
	backend.Send(&pgproto3.AuthenticationCleartextPassword{})
	if result.err = backend.Flush(); result.err != nil {
		return result
	}
	message, err := backend.Receive()
	if err != nil {
		result.err = err
		return result
	}
	password, ok := message.(*pgproto3.PasswordMessage)
	if !ok || password.Password != "fixture-password" {
		result.err = errors.New("incorrect fixture credential")
		return result
	}
	backend.Send(&pgproto3.AuthenticationOk{})
	backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	result.err = backend.Flush()
	return result
}

func TestDatabaseTLSPlaintextChecksConnectedPeer(t *testing.T) {
	config, err := parseDirectConfig("postgres://localhost/tnl?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	connection := databasePeerConn{Conn: local, peer: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5432}}
	returned, err := config.AfterNetConnect(t.Context(), &config.Config, connection)
	var problem *DatabaseTransportError
	if !errors.As(err, &problem) || problem.Code != "remote_plaintext_forbidden" || returned != connection {
		t.Fatal("non-loopback peer gained plaintext access or lost driver cleanup ownership", err)
	}
}

type databasePeerConn struct {
	net.Conn
	peer net.Addr
}

func (c databasePeerConn) RemoteAddr() net.Addr { return c.peer }

func TestDatabaseTLSPolicyKeepsConnectionURLPrivate(t *testing.T) {
	address, err := url.Parse("postgres://app:private-password@database.example/db?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_, err = parseDirectConfig(address.String())
	if err == nil || strings.Contains(err.Error(), "private-password") || strings.Contains(err.Error(), "database.example") {
		t.Fatal("transport failure exposed a database URL", err)
	}
}
