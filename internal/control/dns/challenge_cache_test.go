package dns

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
)

func TestChallengeCacheReadsDoNotReplacePreWriteBoundWithNewTXT(t *testing.T) {
	store, name := propagationChallengeFixture()
	record := ChallengeRecord{ZoneID: "Z123", ZoneDomain: "tunnels.example.test", RecordName: name}
	client, provider := route53TestProvider(t, record.ZoneDomain)
	for index := range client.recordSets[dnsName(record.ZoneDomain)] {
		rr := &client.recordSets[dnsName(record.ZoneDomain)][index]
		if rr.Type == types.RRTypeSoa {
			rr.TTL = aws.Int64(1)
		}
	}
	var persistedAtWrite bool
	client.changeRecords = func(_ context.Context, input *route53.ChangeResourceRecordSetsInput) (*route53.ChangeResourceRecordSetsOutput, error) {
		persistedAtWrite = store.cacheLifetime == time.Second
		client.recordSets[dnsName(record.RecordName)] = []types.ResourceRecordSet{*input.ChangeBatch.Changes[0].ResourceRecordSet}
		return &route53.ChangeResourceRecordSetsOutput{ChangeInfo: &types.ChangeInfo{Id: aws.String("/change/new"), Status: types.ChangeStatusInsync}}, nil
	}
	now := time.Now().UTC()
	m, err := NewChallengeManager(store, provider, &challengeVerifierStub{verified: true}, Config{ManagedDomain: record.ZoneDomain, ManagedZoneID: record.ZoneID})
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	if err := m.PresentSubject(t.Context(), serviceDNSSubject(store.challenge.ServiceID), store.challenge.AuthorizationID); err != nil || !persistedAtWrite {
		t.Fatal("pre-write negative bound was not durable before mutation", err)
	}
	store.challenge.State = "presented"
	if ready, err := m.VerifySubject(t.Context(), serviceDNSSubject(store.challenge.ServiceID), store.challenge.AuthorizationID); err != nil || ready || store.cacheLifetime != time.Second {
		t.Fatal("read replaced pre-write bound with the new TXT TTL", ready, store.cacheLifetime, err)
	}
	deadline := store.cacheReadyAt
	now = deadline
	if ready, err := m.VerifySubject(t.Context(), serviceDNSSubject(store.challenge.ServiceID), store.challenge.AuthorizationID); err != nil || !ready || !store.cacheReadyAt.Equal(deadline) {
		t.Fatal("stable receipt deadline did not release readiness", ready, err)
	}
}

func TestChallengeCacheLegacyReceiptRequiresNewBoundAndReceipt(t *testing.T) {
	store, name := propagationChallengeFixture()
	record := ChallengeRecord{ZoneID: "Z123", ZoneDomain: "tunnels.example.test", RecordName: name}
	value := challengeTXTValue(store.challenge.ChallengeDigest)
	digest := sha256.Sum256([]byte(value))
	store.changes = map[string]controlstate.DNSChallengeChange{
		record.ZoneID + "/" + name: {DesiredDigest: digest, ChangeID: "/change/legacy"},
	}
	client, provider := route53TestProvider(t, record.ZoneDomain)
	client.recordSets[dnsName(name)] = []types.ResourceRecordSet{*simpleRecordSet(name, types.RRTypeTxt, []string{strconv.Quote(value)})}
	now := time.Now().UTC()
	m, err := NewChallengeManager(store, provider, &challengeVerifierStub{verified: true}, Config{ManagedDomain: record.ZoneDomain, ManagedZoneID: record.ZoneID})
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	if err := m.PresentSubject(t.Context(), serviceDNSSubject(store.challenge.ServiceID), store.challenge.AuthorizationID); err != nil {
		t.Fatal(err)
	}
	change, found, err := store.GetDNSChallengeChange(t.Context(), record.ZoneID, name)
	if err != nil || !found || !change.CachePrepared || change.ChangeID == "/change/legacy" || len(client.changes) != 1 || store.cacheLifetime != 900*time.Second {
		t.Fatal("legacy receipt bypassed bound preparation", change, found, err)
	}
	store.challenge.State = "presented"
	if ready, err := m.VerifySubject(t.Context(), serviceDNSSubject(store.challenge.ServiceID), store.challenge.AuthorizationID); err != nil || ready || !store.cacheReadyAt.Equal(now.Add(900*time.Second)) {
		t.Fatal("legacy receipt bypassed the new readiness deadline", ready, err)
	}
}

func TestRoute53ChallengeDoesNotWriteWithoutDurableCacheBound(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		client, provider := route53TestProvider(t, "tunnels.example.test")
		record := ChallengeRecord{ZoneID: "Z123", ZoneDomain: "tunnels.example.test", RecordName: "_acme-challenge.app.tunnels.example.test", DesiredOwnedValues: []string{"owned"}}
		persistErr := errors.New("cache persistence unavailable")
		prepare := func(time.Duration) error { return persistErr }
		var err error
		if refresh {
			_, err = provider.RefreshChallenge(t.Context(), record, prepare)
		} else {
			_, err = provider.ReconcileChallenge(t.Context(), record, prepare)
		}
		if !errors.Is(err, persistErr) || len(client.changes) != 0 {
			t.Fatal("DNS changed without durable pre-write cache bound", refresh, err)
		}
		if refresh {
			_, err = provider.RefreshChallenge(t.Context(), record, nil)
		} else {
			_, err = provider.ReconcileChallenge(t.Context(), record, nil)
		}
		var invalid *challengeCacheInvalid
		reason, classified := failure.ReasonOf(err)
		if !errors.As(err, &invalid) || invalid.Code() != "dns.challenge_cache_invalid" || !invalid.Terminal() ||
			!classified || reason != failure.ServerDNSConflict || invalid.Unwrap() != nil ||
			err.Error() != "DNS challenge change requires cache-bound persistence" || len(client.changes) != 0 {
			t.Fatal("missing callback lost its safe classification or allowed a DNS write", err)
		}
	}
}

func TestChallengeCacheDeadlineSurvivesRestartAndWaitsAfterConfirmedPropagation(t *testing.T) {
	for _, consumer := range []string{"service", "relay", "ingress"} {
		t.Run(consumer, func(t *testing.T) {
			now := time.Date(2026, 12, 9, 20, 40, 0, 0, time.UTC)
			start := now
			exact, wildcard := sha256.Sum256([]byte("exact")), sha256.Sum256([]byte("wildcard"))
			presentations := []controlstate.DNSChallengePresentation{
				{ChallengeDigest: exact, Active: true}, {ChallengeDigest: wildcard, Active: true},
			}
			store := &relayChallengeStoreStub{
				challengeStoreStub: challengeStoreStub{challenge: controlstate.DNSChallengeContext{
					CanonicalDomain: "example.test", Identifier: "*.relay.example.test", State: "presenting",
					ChallengeDigest: exact, Presentations: presentations,
				}},
				challenge: controlstate.RelayDNSChallengeContext{
					OrderID: "order", TLSServerName: "relay.example.test", State: "presenting",
					ChallengeDigest: exact, Presentations: presentations,
				},
			}
			provider := &challengeProviderStub{cacheLifetime: time.Minute, pending: true}
			verifier := &challengeVerifierStub{verified: true}
			// this resolver cached the earlier wildcard-only answer immediately
			// before replacement. control's verifier sees fresh DNS throughout.
			secondary := [][32]byte{wildcard}
			secondaryExpires := start.Add(90 * time.Second)
			makeManager := func() (func() error, func() (bool, error)) {
				t.Helper()
				if consumer == "service" {
					m, err := NewChallengeManager(&store.challengeStoreStub, provider, verifier, Config{ManagedDomain: "example.test", ManagedZoneID: "Z1"})
					if err != nil {
						t.Fatal(err)
					}
					m.now = func() time.Time { return now }
					return func() error { return m.PresentSubject(t.Context(), serviceDNSSubject("service"), "auth") },
						func() (bool, error) { return m.VerifySubject(t.Context(), serviceDNSSubject("service"), "auth") }
				}
				m, err := newInfrastructureChallengeManager(consumer, store, store.GetRelayDNSChallengeContext, provider, verifier, "example.test", "Z1")
				if err != nil {
					t.Fatal(err)
				}
				m.now = func() time.Time { return now }
				return func() error { return m.Present(t.Context(), "order") }, func() (bool, error) { return m.Verify(t.Context(), "order") }
			}
			present, verify := makeManager()
			if err := present(); err != nil {
				t.Fatal(err)
			}
			if len(provider.record.DesiredOwnedValues) != 2 {
				t.Fatal("did not publish the complete RRset")
			}
			store.challenge.State, store.challengeStoreStub.challenge.State = "presented", "presented"
			now = start.Add(30 * time.Second)
			if ready, err := verify(); err != nil || ready || !store.cacheReadyAt.IsZero() {
				t.Fatal("started cache deadline before INSYNC", ready, err)
			}
			provider.pending = false
			if ready, err := verify(); err != nil || ready || !store.cacheReadyAt.Equal(now.Add(time.Minute)) {
				t.Fatal("did not anchor deadline after confirmed propagation", ready, err)
			}
			deadline := store.cacheReadyAt
			_, verify = makeManager() // only the durable store survives this restart.
			now = deadline.Add(-time.Nanosecond)
			if ready, err := verify(); err != nil || ready || !store.cacheReadyAt.Equal(deadline) {
				t.Fatal("restart bypassed or extended cache deadline", ready, err)
			}
			now = deadline
			if ready, err := verify(); err != nil || !ready || !store.cacheReadyAt.Equal(deadline) {
				t.Fatal("deadline did not release validation", ready, err)
			}
			if !now.Before(secondaryExpires) {
				secondary = [][32]byte{exact, wildcard}
			}
			if !slices.Contains(secondary, exact) {
				t.Fatal("secondary still has the earlier RRset at acceptance")
			}
		})
	}
}

func TestChallengeCacheBoundsPersistBeforeLostWriteReceipt(t *testing.T) {
	now := time.Now().UTC()
	digest := sha256.Sum256([]byte("challenge"))
	store := &challengeStoreStub{saveChangeErr: errors.New("receipt persistence unavailable")}
	provider := &challengeProviderStub{cacheLifetime: 30 * time.Minute}
	record := ChallengeRecord{ZoneID: "Z1", RecordName: "_acme-challenge.example.test", DesiredOwnedValues: []string{challengeTXTValue(digest)}}
	if _, err := reconcileChallengeChange(t.Context(), store, provider, &challengeVerifierStub{verified: true}, record, challengeTXTValue(digest), "presenting", func() time.Time { return now }); err == nil {
		t.Fatal("lost receipt was not reported")
	}
	if store.cacheLifetime != 30*time.Minute || len(store.changes) != 0 || provider.calls != 1 {
		t.Fatal("pre-write cache bound was not durable before receipt loss")
	}
	store.saveChangeErr, provider.cacheLifetime = nil, time.Minute
	if _, err := reconcileChallengeChange(t.Context(), store, provider, &challengeVerifierStub{verified: true}, record, challengeTXTValue(digest), "presented", func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if !store.cacheReadyAt.Equal(now.Add(30 * time.Minute)) {
		t.Fatal("recovery forgot the previous positive TTL")
	}
}

func TestRoute53ChallengeCacheLifetimeUsesPreviousTXTAndNegativeSOA(t *testing.T) {
	for _, test := range []struct {
		name                         string
		positive, soa, minimum, want int64
	}{
		{"negative", 0, 900, 86400, 900},
		{"minimum", 60, 900, 75, 75},
		{"previous_positive", 1800, 900, 60, 1800},
		{"negative_only", 0, 30, 30, 30},
	} {
		t.Run(test.name, func(t *testing.T) {
			apex := route53ApexRecords("example.test")
			for index := range apex["example.test."] {
				rr := &apex["example.test."][index]
				if rr.Type == types.RRTypeSoa {
					rr.TTL = aws.Int64(test.soa)
					rr.ResourceRecords = []types.ResourceRecord{{Value: aws.String("ns.example.test. hostmaster.example.test. 1 2 3 4 " + strconv.FormatInt(test.minimum, 10))}}
				}
			}
			var existing *types.ResourceRecordSet
			if test.positive != 0 {
				apex["_acme-challenge.example.test."] = []types.ResourceRecordSet{{
					Name: aws.String("_acme-challenge.example.test."), Type: types.RRTypeTxt, TTL: aws.Int64(test.positive),
				}}
				existing = &apex["_acme-challenge.example.test."][0]
			}
			client := &route53Stub{recordSets: apex}
			provider, err := NewRoute53Provider(client)
			if err != nil {
				t.Fatal(err)
			}
			got, err := provider.challengeCacheLifetime(t.Context(), ChallengeRecord{ZoneID: "Z1", ZoneDomain: "example.test", RecordName: "_acme-challenge.example.test"}, existing)
			if err != nil || got != time.Duration(test.want)*time.Second || len(client.changes) != 0 {
				t.Fatal("incorrect read-only cache bound", got, err)
			}
		})
	}
}

func TestChallengeCacheInvalidSOAHasSafeClassificationAndCause(t *testing.T) {
	apex := route53ApexRecords("example.test")
	for index := range apex["example.test."] {
		rr := &apex["example.test."][index]
		if rr.Type == types.RRTypeSoa {
			rr.ResourceRecords = []types.ResourceRecord{{Value: aws.String("ns.example.test. hostmaster.example.test. 1 2 3 4 secret-provider-value")}}
		}
	}
	provider, err := NewRoute53Provider(&route53Stub{recordSets: apex})
	if err != nil {
		t.Fatal(err)
	}
	_, err = provider.challengeCacheLifetime(t.Context(), ChallengeRecord{ZoneID: "Z1", ZoneDomain: "example.test", RecordName: "_acme-challenge.example.test"}, nil)
	var invalid *challengeCacheInvalid
	var cause *strconv.NumError
	reason, classified := failure.ReasonOf(err)
	if !errors.As(err, &invalid) || invalid.Code() != "dns.challenge_cache_invalid" || !invalid.Terminal() ||
		!errors.As(err, &cause) || cause.Num != "secret-provider-value" || !classified || reason != failure.ServerDNSConflict ||
		strings.Contains(err.Error(), "secret-provider-value") || strings.HasPrefix(err.Error(), "dnscontroller:") {
		t.Fatal("invalid cache metadata lost its cause, classification, or safe rendering")
	}
}
