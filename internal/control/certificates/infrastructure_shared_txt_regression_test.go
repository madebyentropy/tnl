package certificates

import (
	"context"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/certificates/acme"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

// the secondary resolver follows a positive TTL;
// authoritative and control's recursive checks can already see the replacement.
func TestInfrastructureOrderKeepsSharedTXTSetForSecondaryValidation(t *testing.T) {
	now := time.Date(2026, 12, 9, 20, 40, 0, 0, time.UTC)
	const hostname = "relay-a.example.test"
	csr, _ := testCertificateNamesValidity(t, []string{hostname, "*." + hostname}, now.Add(-time.Minute), now.Add(time.Hour))
	work := controlstate.InfrastructureCertificateOrderWork{
		ID: "shared-txt-order", RelayServiceID: "relay-a", TLSServerName: hostname,
		CSRDER: csr, State: "pending", AvailableAt: now,
	}
	api := &sharedTXTACME{
		acmeStub: &acmeStub{
			order: acme.Order{
				URL: "https://acme.example.test/order", Status: "pending",
				Finalize: "https://acme.example.test/finalize", Expires: timePointer(now.Add(time.Hour)),
				Identifiers: []acme.Identifier{
					{Type: "dns", Value: hostname}, {Type: "dns", Value: "*." + hostname},
				},
				Authorizations: []string{"https://acme.example.test/wildcard", "https://acme.example.test/exact"},
			},
			authorizations: make(map[string]acme.Authorization),
		},
	}
	for index, url := range api.order.Authorizations {
		api.authorizations[url] = acme.Authorization{
			URL: url, Status: "pending", Identifier: acme.Identifier{Type: "dns", Value: hostname},
			Wildcard: index == 0, Expires: timePointer(now.Add(time.Hour)),
			Challenges: []acme.Challenge{{Type: "dns-01", URL: url + "/challenge", Token: url + "/token"}},
		}
	}
	dns := &sharedTXTResolver{work: &work, now: &now}
	api.dns = dns
	worker := &InfrastructureWorker{config: InfrastructureConfig{
		DNSChallenges: dns, PollInterval: time.Second, Profile: "tlsserver",
	}}
	var operationErr error
	for range 40 {
		if work.AvailableAt.After(now) {
			now = work.AvailableAt
		}
		operationErr = worker.advance(t.Context(), api, &work, now)
		if operationErr != nil || api.acceptCalls == 2 || work.State == "ready_to_finalize" {
			break
		}
		now = now.Add(time.Second)
	}
	if api.acceptCalls != 2 || !api.firstAcceptComplete || api.secondaryFailures != 0 || operationErr != nil {
		t.Fatalf("shared TXT validation: accepts=%d full_set_before_first_accept=%t secondary_failures=%d operation_failed=%t",
			api.acceptCalls, api.firstAcceptComplete, api.secondaryFailures, operationErr != nil)
	}
	if dns.cleanupCalls != 0 {
		t.Fatal("removed an authorization value before the order completed")
	}
}

type sharedTXTACME struct {
	*acmeStub
	dns                 *sharedTXTResolver
	firstAcceptComplete bool
	secondaryFailures   int
}

func (a *sharedTXTACME) AcceptChallenge(ctx context.Context, challengeURL string) (time.Time, error) {
	if a.acceptCalls == 0 {
		a.firstAcceptComplete = len(a.dns.authoritative) == len(a.order.Authorizations)
	}
	for url, authorization := range a.authorizations {
		if authorization.Challenges[0].URL != challengeURL {
			continue
		}
		keyAuthorization, err := a.KeyAuthorization(authorization.Challenges[0].Token)
		if err != nil {
			return time.Time{}, err
		}
		if a.dns.secondaryContains(sha256.Sum256([]byte(keyAuthorization))) {
			authorization.Status = "valid"
		} else {
			authorization.Status = "invalid"
			a.secondaryFailures++
		}
		a.authorizations[url] = authorization
	}
	return a.acmeStub.AcceptChallenge(ctx, challengeURL)
}

type sharedTXTResolver struct {
	work          *controlstate.InfrastructureCertificateOrderWork
	now           *time.Time
	authoritative [][32]byte
	secondary     [][32]byte
	cacheExpires  time.Time
	cleanupCalls  int
}

func (d *sharedTXTResolver) Present(context.Context, string) error {
	d.authoritative = nil
	for _, authorization := range d.work.Authorizations {
		if authorization.ChallengeType == "dns-01" {
			d.authoritative = append(d.authoritative, authorization.ChallengeDigest)
		}
	}
	return nil
}

func (d *sharedTXTResolver) Verify(context.Context, string) (bool, error) {
	// fresh authoritative/current-recursive observations are not proof that the
	// independent secondary resolver has discarded its earlier positive answer.
	return slices.Contains(d.authoritative, d.work.ChallengeDigest), nil
}

func (d *sharedTXTResolver) Cleanup(context.Context, string) error {
	d.cleanupCalls++
	d.authoritative = nil
	return nil
}

func (d *sharedTXTResolver) secondaryContains(digest [32]byte) bool {
	if !d.cacheExpires.After(*d.now) {
		d.secondary = slices.Clone(d.authoritative)
		d.cacheExpires = d.now.Add(time.Minute)
	}
	return slices.Contains(d.secondary, digest)
}
