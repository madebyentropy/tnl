package certificates

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/certificates/acme"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
)

func TestInfrastructureFailureClassificationSurvivesCleanupRetries(t *testing.T) {
	now := time.Now().UTC()
	problem := &acme.Problem{Type: "urn:ietf:params:acme:error:unauthorized", Status: 403, Detail: `incorrect TXT "secret-value"`}
	remote := acme.Authorization{Identifier: acme.Identifier{Type: "dns", Value: "relay.example.test"},
		Challenges: []acme.Challenge{{URL: "https://acme.example/challenge", Error: problem}}}
	err := rejectedAuthorization(remote, remote.Challenges[0].URL)
	var rejected *authorizationRejected
	if !errors.As(err, &rejected) || rejected.Code() != "certificate.authorization_rejected" ||
		!errors.Is(err, problem) || !isTerminal(err) || certificateFailureReason(err) != failure.ServerCertificateRejected ||
		strings.Contains(err.Error(), "secret-value") || strings.Contains(problem.Error(), "secret-value") {
		t.Fatal("rejection lost classification, cause identity, or safe output")
	}
	dns := &relayDNSChallengesStub{err: errors.New("cleanup temporarily unavailable")}
	worker := &InfrastructureWorker{config: InfrastructureConfig{DNSChallenges: dns, FailedRetryInterval: time.Hour}}
	work := controlstate.InfrastructureCertificateOrderWork{State: "validating", ChallengeURL: remote.Challenges[0].URL}
	worker.applyFailure(&work, err, now)
	originalReason := work.LastError
	if originalReason != string(failure.ServerCertificateRejected) || work.State != "failed_cleaning" {
		t.Fatal("terminal failure did not retain safe classification")
	}
	cleanupErr := worker.advance(t.Context(), nil, &work, now)
	if !errors.Is(cleanupErr, dns.err) {
		t.Fatal("cleanup lost original cause")
	}
	worker.applyFailure(&work, cleanupErr, now)
	if work.LastError != originalReason || work.State != "failed_cleaning" || !work.AvailableAt.After(now) {
		t.Fatal("retry replaced the certificate failure with its cleanup error")
	}
	dns.err = nil
	if err := worker.advance(t.Context(), nil, &work, now); err != nil || work.State != "failed" || work.LastError != originalReason {
		t.Fatal("successful cleanup erased the terminal classification", err)
	}
}

func TestAuthorizationPresentationBarrierIncludesFutureWork(t *testing.T) {
	now := time.Now().UTC()
	api := &acmeStub{}
	authorizations := []controlstate.ACMEAuthorizationWork{
		{State: "presenting", AvailableAt: now.Add(time.Minute)},
		{State: "presented", AvailableAt: now},
	}
	presented, verified := 0, 0
	handled, err := advanceAuthorizationSet(t.Context(), api, authorizations, now, time.Second,
		func(*controlstate.ACMEAuthorizationWork) error { presented++; return nil },
		func(*controlstate.ACMEAuthorizationWork) (bool, error) { verified++; return true, nil })
	if err != nil || handled || presented != 0 || verified != 0 || api.acceptCalls != 0 ||
		!nextAuthorizationAt(authorizations, now).Equal(now.Add(time.Minute)) {
		t.Fatal("future presentation did not fence early CA acceptance", err)
	}
}

func TestInfrastructureCachedValidAuthorizationsNeedNoDNS(t *testing.T) {
	now := time.Now().UTC()
	host := "relay.example.test"
	for _, names := range [][]string{{host}, {"*." + host, host}} {
		csr, _ := testCertificateNamesValidity(t, names, now.Add(-time.Minute), now.Add(time.Hour))
		api := &acmeStub{order: acme.Order{URL: "https://acme.example/order", Finalize: "https://acme.example/finalize", Status: "ready"},
			authorizations: map[string]acme.Authorization{}}
		for index, name := range names {
			url := "https://acme.example/" + name
			api.order.Identifiers = append(api.order.Identifiers, acme.Identifier{Type: "dns", Value: name})
			api.order.Authorizations = append(api.order.Authorizations, url)
			api.authorizations[url] = acme.Authorization{URL: url, Status: "valid", Wildcard: index == 0 && len(names) == 2,
				Identifier: acme.Identifier{Type: "dns", Value: host}, Expires: timePointer(now.Add(time.Hour))}
		}
		dns := &relayDNSChallengesStub{err: errors.New("must not call DNS")}
		worker := &InfrastructureWorker{config: InfrastructureConfig{DNSChallenges: dns}}
		work := controlstate.InfrastructureCertificateOrderWork{State: "pending", TLSServerName: host, CSRDER: csr}
		for range 3 {
			if err := worker.advance(context.Background(), api, &work, now); err != nil {
				t.Fatal(err)
			}
		}
		if work.State != "ready_to_finalize" || len(work.Authorizations) != len(names) || api.acceptCalls != 0 || len(dns.presentCalls) != 0 {
			t.Fatal("cached valid authorizations were not validated without DNS")
		}
	}
}
