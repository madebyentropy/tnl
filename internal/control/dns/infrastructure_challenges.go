package dns

import (
	"context"
	"errors"
	"strings"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

type infrastructureChallengeStore interface {
	ChallengeChangeStore
	WithDNSRecordLock(context.Context, string, func() error) error
}

type InfrastructureChallengeManager struct {
	kind         string
	store        infrastructureChallengeStore
	load         func(context.Context, string) (controlstate.RelayDNSChallengeContext, error)
	provider     ChallengeProvider
	verifier     ChallengeVerifier
	serverDomain string
	zoneID       string
	observer     DNSObserver
	now          func() time.Time
}

func (m *InfrastructureChallengeManager) SetObserver(observer DNSObserver) { m.observer = observer }

func NewControlChallengeManager(db *controlstate.Database, orders *controlstate.PublicControlCertificates, provider ChallengeProvider, verifier ChallengeVerifier, domain, zone string) (*InfrastructureChallengeManager, error) {
	if db == nil || orders == nil {
		return nil, controlstate.ErrRelayCertificateWorkInvalid
	}
	return newInfrastructureChallengeManager("control_challenge", db, orders.DNSChallenge, provider, verifier, domain, zone)
}

func newInfrastructureChallengeManager(
	kind string,
	store infrastructureChallengeStore,
	load func(context.Context, string) (controlstate.RelayDNSChallengeContext, error),
	provider ChallengeProvider,
	verifier ChallengeVerifier,
	serverDomain, zoneID string,
) (*InfrastructureChallengeManager, error) {
	if store == nil || load == nil || provider == nil || verifier == nil || serverDomain == "" || zoneID == "" {
		return nil, errors.New("dnscontroller: invalid infrastructure DNS challenge configuration")
	}
	return &InfrastructureChallengeManager{
		kind: kind, load: load,
		store: store, provider: provider, verifier: verifier, serverDomain: serverDomain, zoneID: zoneID, now: time.Now,
	}, nil
}

func (m *InfrastructureChallengeManager) Present(ctx context.Context, orderID string) error {
	started := time.Now()
	_, err := m.reconcile(ctx, orderID, controlstate.RelayCertificatePresenting)
	observeDNS(ctx, m.observer, m.kind, "provider", started, true, err)
	return err
}

func (m *InfrastructureChallengeManager) Verify(ctx context.Context, orderID string) (bool, error) {
	started := time.Now()
	verified, err := m.reconcile(ctx, orderID, controlstate.RelayCertificatePresented)
	observeDNS(ctx, m.observer, m.kind, "verify", started, verified, err)
	return verified, err
}

func (m *InfrastructureChallengeManager) Cleanup(ctx context.Context, orderID string) error {
	started := time.Now()
	_, err := m.reconcile(ctx, orderID, controlstate.RelayCertificateCleaning)
	observeDNS(ctx, m.observer, m.kind, "cleanup", started, true, err)
	return err
}

func (m *InfrastructureChallengeManager) reconcile(ctx context.Context, orderID string, state controlstate.RelayCertificateOrderState) (bool, error) {
	initial, err := m.load(ctx, orderID)
	if err != nil {
		return false, err
	}
	recordName := "_acme-challenge." + initial.TLSServerName
	verified := false
	err = m.store.WithDNSRecordLock(ctx, recordName, func() error {
		challenge, record, expected, err := m.challengeRecord(ctx, orderID)
		if err != nil {
			return err
		}
		cleanup := state == controlstate.RelayCertificateCleaning &&
			(challenge.State == controlstate.RelayCertificateFailedCleaning || challenge.State == controlstate.RelayCertificateAuthorizationCleaning)
		if challenge.State != state && !cleanup || record.RecordName != recordName {
			return terminalf("cannot reconcile infrastructure DNS challenge in state %q for %q", challenge.State, record.RecordName)
		}
		verified, err = reconcileChallengeChange(ctx, m.store, m.provider, m.verifier, record, expected, string(state), m.now)
		return err
	})
	return verified, err
}

func (m *InfrastructureChallengeManager) challengeRecord(
	ctx context.Context,
	orderID string,
) (controlstate.RelayDNSChallengeContext, ChallengeRecord, string, error) {
	challenge, err := m.load(ctx, orderID)
	if err != nil {
		return controlstate.RelayDNSChallengeContext{}, ChallengeRecord{}, "", err
	}
	if challenge.TLSServerName != m.serverDomain && !strings.HasSuffix(challenge.TLSServerName, "."+m.serverDomain) {
		return controlstate.RelayDNSChallengeContext{}, ChallengeRecord{}, "", terminalf("infrastructure DNS challenge is outside the server domain")
	}
	record := ChallengeRecord{
		ZoneID: m.zoneID, ZoneDomain: m.serverDomain,
		RecordName: "_acme-challenge." + challenge.TLSServerName,
	}
	record.DesiredOwnedValues, record.PreviouslyOwnedValues = challengeTXTValues(challenge.Presentations)
	expected := challengeTXTValue(challenge.ChallengeDigest)
	return challenge, record, expected, nil
}
