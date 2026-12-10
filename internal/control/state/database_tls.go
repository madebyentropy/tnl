package state

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
)

// DatabaseTransportError rejects connection settings or an established socket
// before postgresql sends identity, password, or query messages.
type DatabaseTransportError struct {
	Code string
	Err  error
}

func (e *DatabaseTransportError) Error() string {
	return "database connection requires verified TLS 1.3 with the configured key agreement; plaintext is limited to loopback or Unix sockets"
}

func (e *DatabaseTransportError) Unwrap() error { return e.Err }

func databaseConnectionURL(rawURL string) (string, error) {
	if err := validateDatabaseURL(rawURL); err != nil {
		return "", &DatabaseTransportError{Code: "invalid_connection_settings", Err: err}
	}
	address, _ := url.Parse(rawURL)
	parameters := address.Query()
	if len(parameters["sslmode"]) > 1 || parameters.Has("ssl") {
		return "", &DatabaseTransportError{Code: "ambiguous_tls_settings"}
	}
	switch parameters.Get("sslmode") {
	case "":
		// the URI determines local development, not a private DNS suffix.
		if localDatabaseHost(address.Hostname()) {
			parameters.Set("sslmode", "disable")
		} else {
			parameters.Set("sslmode", "verify-full")
		}
	case "require", "verify-full":
		// retain the common provider URI spelling without inheriting libpq's
		// unverified sslmode=require behavior.
		parameters.Set("sslmode", "verify-full")
	case "disable":
		// check every effective host after pgx resolves URI/environment inputs.
	default:
		return "", &DatabaseTransportError{Code: "tls_verification_required"}
	}
	address.RawQuery = parameters.Encode()
	return address.String(), nil
}

func localDatabaseHost(host string) bool {
	if strings.HasPrefix(host, "/") || strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.Zone() == "" && address.Unmap().IsLoopback()
}

func configureDatabaseTLS(config *pgconn.Config, allowClassical bool) error {
	apply := func(host string, trust *tls.Config) error {
		if trust == nil {
			if !localDatabaseHost(host) {
				return &DatabaseTransportError{Code: "remote_plaintext_forbidden"}
			}
			return nil
		}
		if trust.InsecureSkipVerify || trust.ServerName == "" {
			return &DatabaseTransportError{Code: "tls_verification_required"}
		}
		// pgx keys rotating client-certificate loaders by this pointer. replacing
		// it with a clone would silently disconnect those loaders.
		if allowClassical {
			tlspolicy.ConfigureAllowClassicalTLS(trust)
		} else {
			tlspolicy.ConfigurePostQuantum(trust)
		}
		return nil
	}
	if err := apply(config.Host, config.TLSConfig); err != nil {
		return err
	}
	for _, fallback := range config.Fallbacks {
		if err := apply(fallback.Host, fallback.TLSConfig); err != nil {
			return err
		}
	}
	previous := config.AfterNetConnect
	config.AfterNetConnect = func(ctx context.Context, attempt *pgconn.Config, connection net.Conn) (net.Conn, error) {
		if secured, ok := connection.(*tls.Conn); ok {
			// pgx constructs TLS lazily; complete and verify it before the
			// PostgreSQL startup message reveals even the database user.
			if err := secured.HandshakeContext(ctx); err != nil {
				return connection, &DatabaseTransportError{Code: "tls_handshake_failed", Err: err}
			}
			state := secured.ConnectionState()
			if state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 {
				return connection, &DatabaseTransportError{Code: "tls_verification_required"}
			}
			if !databaseKeyAgreementAllowed(state.CurveID, allowClassical) {
				return connection, &DatabaseTransportError{Code: "key_agreement_required"}
			}
		} else if attempt.TLSConfig == nil {
			// validate the connected peer too: a hostname must not turn the
			// loopback exception into a remote plaintext connection.
			if _, local := connection.RemoteAddr().(*net.UnixAddr); !local {
				address, err := netip.ParseAddrPort(connection.RemoteAddr().String())
				if err != nil || !address.Addr().Unmap().IsLoopback() {
					return connection, &DatabaseTransportError{Code: "remote_plaintext_forbidden"}
				}
			}
		} else {
			return connection, &DatabaseTransportError{Code: "tls_required"}
		}
		if err := context.Cause(ctx); err != nil {
			return connection, errors.Join(ctx.Err(), err)
		}
		if previous != nil {
			return previous(ctx, attempt, connection)
		}
		return connection, nil
	}
	return nil
}

func databaseKeyAgreementAllowed(group tls.CurveID, allowClassical bool) bool {
	if group == tls.X25519MLKEM768 {
		return true
	}
	return allowClassical && (group == tls.X25519 || group == tls.CurveP256 || group == tls.CurveP384)
}
