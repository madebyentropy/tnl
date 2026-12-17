package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestDatabaseHostnameRequiresOnlyTheBoundAddress(t *testing.T) {
	const hostname = "orders.production.shop.example.test"
	const alias = "127-" + hostname
	for _, test := range []struct {
		addresses []string
		ok        bool
	}{
		{[]string{"127.0.0.1"}, true},
		{[]string{"127.0.0.1", "::1"}, false},
		{[]string{"127.0.0.2"}, false},
		{[]string{"127.0.0.1", "192.0.2.1"}, false},
		{nil, false},
	} {
		lookup := func(_ context.Context, network, name string) ([]netip.Addr, error) {
			if network != "ip" || name != alias {
				t.Fatal("looked up the public name or skipped an address family", network, name)
			}
			var result []netip.Addr
			for _, value := range test.addresses {
				result = append(result, netip.MustParseAddr(value))
			}
			return result, nil
		}
		err := checkDatabaseHostname(t.Context(), "postgres", hostname, alias, "127.0.0.1:15432", lookup)
		if test.ok {
			if err != nil {
				t.Fatal(err)
			}
		} else if dns, ok := errors.AsType[*ConnectorDNSRequired](err); !ok || dns.Hostname != alias || dns.Address != "127.0.0.1" {
			t.Fatal("accepted wrong DNS or omitted the required mapping", test.addresses, err)
		}
	}
}

func TestDatabaseHostnameMustSurviveCertificateReplacement(t *testing.T) {
	const hostname = "orders.production.shop.example.test"
	check := verifyDatabaseHostname("127-" + hostname)
	if check(tls.ConnectionState{}) == nil {
		t.Fatal("accepted missing verification")
	}
	for _, name := range []string{"*.production.shop.example.test", hostname, "*.staging.shop.example.test", "*.production.shop.example.test"} {
		leaf := &x509.Certificate{DNSNames: []string{name}}
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		if err := check(state); (err == nil) != (name == "*.production.shop.example.test") {
			t.Fatal("unexpected certificate coverage", name, err)
		}
	}
}

func TestDatabaseHostnameProfilesKeepServiceIdentityAndPort(t *testing.T) {
	const hostname = "orders.production.shop.example.test"
	const alias = "127-" + hostname
	for _, protocol := range []controlv1.ServiceProtocol{controlv1.Postgres, controlv1.Mysql} {
		service := controlv1.ServiceSummary{Id: "svc_0123456789ABCDEFGHIJKL", Enabled: true, Protocol: protocol,
			Endpoint: &controlv1.ServiceEndpoint{Hostname: hostname, Port: 25443, Public: true}}
		for _, port := range []string{"15432", "15433"} {
			profile, err := serviceConnectionProfile(service, "127.0.0.1:"+port, alias)
			if err != nil || profile.Hostname != hostname || profile.Host != "127.0.0.1" || profile.DatabaseHost() != alias || profile.ServicePort != 25443 {
				t.Fatal("lost local dial or public service identity", err)
			}
			if protocol == controlv1.Postgres {
				uri, err := url.Parse(profile.Command[1])
				if err != nil || uri.Hostname() != alias || uri.Port() != port || uri.Query().Get("sslmode") != "verify-full" || !slices.Contains(profile.postgresEnvironment(nil), "PGHOST="+alias) {
					t.Fatal("wrong libpq settings", profile.Command, err)
				}
			} else {
				args, err := clientArgv(profile, "mysql", []string{"-u", "reader"})
				if err != nil || !slices.Contains(args, "--host="+alias) || !slices.Contains(args, "--port="+port) ||
					!slices.Contains(args, "--ssl-mode=VERIFY_IDENTITY") || !slices.Contains(args, "--ssl-ca="+profile.ServerCAFile) || !strings.HasSuffix(strings.Join(args, " "), "-u reader") {
					t.Fatal("wrong verified mysql command", args, err)
				}
			}
		}
		if _, err := serviceConnectionProfile(service, "127.0.0.1:15432", "127-other.production.shop.example.test"); err == nil {
			t.Fatal("accepted another service's alias")
		}
	}
}
