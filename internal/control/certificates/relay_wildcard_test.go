package certificates

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/certificates/acme"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

func TestRelayWildcardOrderAuthorizesAndCleansBothNames(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	const host = "relay-a.example.test"
	names := []string{"*." + host, host}
	csr, certificate := testCertificateNamesValidity(t, names, now.Add(-time.Minute), now.Add(time.Hour))
	api := &acmeStub{
		order: acme.Order{URL: "https://acme.example/order", Status: "pending", Finalize: "https://acme.example/finalize",
			Identifiers:    []acme.Identifier{{Type: "dns", Value: host}, {Type: "dns", Value: "*." + host}},
			Authorizations: []string{"https://acme.example/exact", "https://acme.example/wildcard"}},
		authorizations: map[string]acme.Authorization{},
		certificatePEM: certificate,
	}
	for i, url := range api.order.Authorizations {
		api.authorizations[url] = acme.Authorization{URL: url, Status: "pending", Identifier: acme.Identifier{Type: "dns", Value: host},
			Wildcard: i == 1, Expires: timePointer(now.Add(time.Hour)),
			Challenges: []acme.Challenge{{Type: "dns-01", URL: url + "/challenge", Token: url + "/token"}}}
	}
	dns := &relayDNSChallengesStub{verified: true}
	worker := &InfrastructureWorker{config: InfrastructureConfig{DNSChallenges: dns, PollInterval: time.Second, Profile: "tlsserver"}}
	work := controlstate.RelayCertificateOrderWork{ID: "wildcard-order", TLSServerName: host, CSRDER: csr, State: "pending"}
	step := func() {
		t.Helper()
		now = now.Add(time.Second)
		if err := worker.advance(t.Context(), api, &work, now); err != nil {
			t.Fatal(err)
		}
	}
	step()
	if !slices.Equal(api.newOrders[0].identifiers, names) {
		t.Fatal("order omitted wildcard scope")
	}
	step() // discover the complete authorization set before publishing DNS.
	if len(work.Authorizations) != 2 || work.State != "presenting" {
		t.Fatal("did not persist both authorizations")
	}
	step()
	step()
	if work.State != "presented" || api.acceptCalls != 0 || len(dns.cleanupCalls) != 0 {
		t.Fatal("accepted or cleaned a challenge before all presentations")
	}
	for _, url := range api.order.Authorizations {
		step() // accept without changing the complete desired TXT set.
		authorization := api.authorizations[url]
		authorization.Status = "valid"
		api.authorizations[url] = authorization
	}
	step()
	step()
	if len(dns.cleanupCalls) != 0 {
		t.Fatal("removed a value while the order was authorizing")
	}
	api.order.Status = "ready"
	step()
	api.finalizedOrder = api.order
	api.finalizedOrder.Status = "processing"
	step()
	api.order.Status, api.order.Certificate = "valid", "https://acme.example/certificate"
	step()
	dns.err = errors.New("temporary DNS cleanup failure")
	if err := worker.advance(t.Context(), api, &work, now); err == nil || work.State != "cleaning" || len(work.Authorizations) != 2 {
		t.Fatal("failed cleanup discarded its owned set")
	}
	dns.err = nil
	step()
	if work.State != "complete" || !slices.Equal(work.CertificatePEM, certificate) || len(dns.cleanupCalls) != 2 {
		t.Fatal("dual authorization did not complete with cleaned DNS", work.State, len(dns.cleanupCalls))
	}
}

func TestRelayWildcardOrderRejectsChangedScope(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	const host = "relay-a.example.test"
	csr, _ := testCertificateNamesValidity(t, []string{host, "*." + host}, now.Add(-time.Minute), now.Add(time.Hour))
	work := controlstate.RelayCertificateOrderWork{TLSServerName: host, CSRDER: csr}
	for _, names := range [][]string{{host}, {"*." + host}, {"other.example.test", host}, {host, host}, {"*.*." + host, host}} {
		order := acme.Order{URL: "https://acme.example/order", Status: "ready", Finalize: "https://acme.example/finalize"}
		for _, name := range names {
			order.Identifiers = append(order.Identifiers, acme.Identifier{Type: "dns", Value: name})
		}
		if err := validateInfrastructureOrder(order, work); err == nil {
			t.Fatal("changed certificate scope accepted", names)
		}
	}
}
