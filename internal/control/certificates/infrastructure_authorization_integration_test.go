package certificates

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/certificates/acme"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

func TestIntegrationInfrastructureAuthorizationSetSurvivesEveryClaim(t *testing.T) {
	for _, kind := range []string{"relay", "ingress", "control"} {
		t.Run(kind, func(t *testing.T) {
			database, _ := relayLifecycleDatabase(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			host := kind + ".example.test"
			account, err := database.EnsureACMEAccount(t.Context(), "https://acme.example.test/directory", "operator@example.test", now)
			if err != nil {
				t.Fatal(err)
			}
			account, err = database.UpdateACMEAccountRegistration(t.Context(), account.ID, account.ContactEmail, "https://acme.example.test/account", "", now)
			if err != nil {
				t.Fatal(err)
			}
			names := []string{host}
			var orders infrastructureStore
			var load func(context.Context, string) (controlstate.RelayDNSChallengeContext, error)
			if kind == "relay" {
				if _, err := database.RegisterRelay(t.Context(), controlstate.RelayRegistration{
					RelayServiceID: "relay", RelayID: "relay-node", RelayRunID: "relay-run", ProtocolVersion: 1,
					RelayAddress: host + ":443", TLSServerName: host, ConnectorAddress: "node." + host + ":443", ConnectorTLSServerName: "node." + host,
					InternalRelayAddress: "relay.internal:9445", ConnectionCapacity: 1, StreamCapacity: 10,
				}, now, time.Hour); err != nil {
					t.Fatal(err)
				}
				names = []string{"*." + host, host}
				orders, load = relayOrders{database}, database.GetRelayDNSChallengeContext
			} else if kind == "control" {
				control, err := database.PublicControlCertificates(host)
				if err != nil {
					t.Fatal(err)
				}
				orders, load = control, control.DNSChallenge
			} else {
				if err := database.ConfigureIngressCertificates(t.Context(), map[string]string{"https://" + host: "ingress-a"}, true); err != nil {
					t.Fatal(err)
				}
				orders, load = ingressOrders{database}, database.GetIngressDNSChallengeContext
			}
			store := &recordingInfrastructureStore{infrastructureStore: orders}
			dns := &durableInfrastructureDNS{load: load, want: len(names)}
			api := &acmeStub{order: acme.Order{URL: "https://acme.example.test/order", Finalize: "https://acme.example.test/finalize", Status: "pending"},
				authorizations: map[string]acme.Authorization{}}
			for index, name := range names {
				url := fmt.Sprintf("https://acme.example.test/auth/%d", index)
				api.order.Identifiers = append(api.order.Identifiers, acme.Identifier{Type: "dns", Value: name})
				api.order.Authorizations = append(api.order.Authorizations, url)
				api.authorizations[url] = acme.Authorization{URL: url, Status: "pending", Identifier: acme.Identifier{Type: "dns", Value: host},
					Wildcard: strings.HasPrefix(name, "*."), Expires: timePointer(now.Add(time.Hour)),
					Challenges: []acme.Challenge{{Type: "dns-01", URL: url + "/challenge", Token: fmt.Sprintf("fixture-token-%d", index)}}}
			}
			api.getOrder = func(string) (acme.Order, error) {
				order := api.order
				if api.acceptCalls == len(names) {
					order.Status = "ready"
				}
				return order, nil
			}
			for range 20 {
				// a new worker object reads every step back through PostgreSQL;
				// no authorization or scheduler progress survives in process memory.
				worker := &InfrastructureWorker{kind: kind, store: store,
					config: InfrastructureConfig{WorkerID: "control", AccountID: account.ID, Profile: "tlsserver", DNSChallenges: dns, PollInterval: time.Second, LeaseDuration: time.Minute, FailedRetryInterval: time.Hour},
					now:    func() time.Time { return now }, client: func(controlstate.ACMEAccount) (acmeAPI, error) { return api, nil }}
				found, err := worker.processOne(t.Context())
				if err != nil || !found {
					t.Fatal("durable worker iteration", found, err)
				}
				if store.saved.State == "ready_to_finalize" {
					break
				}
				now = store.saved.AvailableAt
			}
			if store.saved.State != "ready_to_finalize" || len(store.saved.Authorizations) != len(names) ||
				api.acceptCalls != len(names) || dns.presents != len(names) || dns.cleanups != 0 ||
				!allAuthorizationsValid(store.saved.Authorizations) {
				t.Fatal("durable authorization set did not advance intact")
			}
		})
	}
}

type recordingInfrastructureStore struct {
	infrastructureStore
	saved controlstate.InfrastructureCertificateOrderWork
}

func (s *recordingInfrastructureStore) Save(ctx context.Context, work controlstate.InfrastructureCertificateOrderWork, now time.Time) (controlstate.InfrastructureCertificateOrderWork, error) {
	saved, err := s.infrastructureStore.Save(ctx, work, now)
	if err == nil {
		s.saved = saved
	}
	return saved, err
}

type durableInfrastructureDNS struct {
	load                     func(context.Context, string) (controlstate.RelayDNSChallengeContext, error)
	want, presents, cleanups int
}

func (d *durableInfrastructureDNS) Present(ctx context.Context, order string) error {
	d.presents++
	return d.requireCompleteSet(ctx, order)
}
func (d *durableInfrastructureDNS) Verify(ctx context.Context, order string) (bool, error) {
	err := d.requireCompleteSet(ctx, order)
	return err == nil, err
}
func (d *durableInfrastructureDNS) Cleanup(context.Context, string) error {
	d.cleanups++
	return nil
}
func (d *durableInfrastructureDNS) requireCompleteSet(ctx context.Context, order string) error {
	challenge, err := d.load(ctx, order)
	if err != nil {
		return err
	}
	var digests [][32]byte
	for _, presentation := range challenge.Presentations {
		if presentation.Active && !slices.Contains(digests, presentation.ChallengeDigest) {
			digests = append(digests, presentation.ChallengeDigest)
		}
	}
	if len(digests) != d.want {
		return fmt.Errorf("incomplete durable presentation set")
	}
	return nil
}
