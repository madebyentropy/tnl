package connector

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
)

// ConnectorDNSRequired identifies the exact mapping a single-host database
// client needs. never change the service's public DNS or the machine's resolver.
type ConnectorDNSRequired struct {
	Hostname, Address string
}

func (*ConnectorDNSRequired) Error() string {
	return "the database connector hostname must resolve only to the local listener"
}

type lookupIP func(context.Context, string, string) ([]netip.Addr, error)

func checkDatabaseHostname(ctx context.Context, protocol, hostname, alias, listen string, lookup lookupIP) error {
	address, err := netip.ParseAddrPort(listen)
	if err != nil || !address.Addr().IsLoopback() || address.Port() == 0 || alias == "" ||
		alias != naming.DatabaseConnectorHostname(protocol, hostname) {
		return failure.Wrap("select database connector hostname", failure.ConnectProtocolMismatch, errors.New("expected a database with an automatic hostname"))
	}
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	answers, err := lookup(bounded, "ip", alias)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	matches := err == nil && len(answers) != 0
	for _, answer := range answers {
		if answer.Unmap() != address.Addr().Unmap() {
			matches = false
			break
		}
	}
	if matches {
		return nil
	}
	return failure.Wrap("resolve database connector hostname", failure.ConnectionUnavailable,
		&ConnectorDNSRequired{Hostname: alias, Address: address.Addr().String()})
}

// the inner peer still authenticates the canonical service. the same leaf
// must also cover the connector name on every new publisher connection.
func verifyDatabaseHostname(alias string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return errors.New("missing verified service certificate")
		}
		if len(state.PeerCertificates[0].DNSNames) != 1 {
			return errors.New("database connector hostname requires an environment wildcard")
		}
		return state.PeerCertificates[0].VerifyHostname(alias)
	}
}
