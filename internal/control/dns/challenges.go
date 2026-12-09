package dns

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
)

type ChallengeRecord struct {
	ZoneID                string
	ZoneDomain            string
	CustomZone            bool
	AuthorityReference    string
	TeamID                string
	DomainID              string
	Nameservers           []string
	DelegationSetID       string
	RecordName            string
	DesiredOwnedValues    []string
	PreviouslyOwnedValues []string
}

type ChallengeStore interface {
	ChallengeChangeStore
	GetDNSAuthority(context.Context, string) (controlstate.DNSAuthority, error)
	GetDNSChallengeContextForSubject(context.Context, controlstate.CertificateSubject, string) (controlstate.DNSChallengeContext, error)
	WithDNSRecordLock(context.Context, string, func() error) error
}

var ErrChallengesNotConfigured = terminalReasonf(failure.ServerDNSConfigInvalid, "DNS challenge automation is not configured")

// each mutation must prepare its pre-write cache bound durably before calling
// the provider's write API. unchanged reads must not prepare a new bound.
type ChallengeProvider interface {
	ReconcileChallenge(context.Context, ChallengeRecord, func(time.Duration) error) (Zone, error)
	RefreshChallenge(context.Context, ChallengeRecord, func(time.Duration) error) (Zone, error)
	ChangeReady(context.Context, string) (bool, error)
}

type ChallengeChangeStore interface {
	GetDNSChallengeChange(context.Context, string, string) (controlstate.DNSChallengeChange, bool, error)
	SaveDNSChallengeChange(context.Context, string, string, [32]byte, string, time.Time) error
	PrepareDNSChallengeCache(context.Context, string, string, [32]byte, time.Duration) error
	ConfirmDNSChallengeCache(context.Context, string, string, [32]byte, string, time.Time) (time.Time, error)
}

// ErrChallengePropagationPending means a durable provider change is not ready
// yet. callers must wait before marking cleanup complete.
var ErrChallengePropagationPending = &ChallengePropagationPending{}

type ChallengePropagationPending struct{}

func (*ChallengePropagationPending) Error() string {
	return "DNS challenge change is still propagating"
}

func (*ChallengePropagationPending) Code() string { return "dns.challenge_propagation_pending" }

type ChallengeVerifier interface {
	VerifyChallenge(context.Context, string, string, []string) (bool, error)
}

type ChallengeManager struct {
	store    ChallengeStore
	provider ChallengeProvider
	verifier ChallengeVerifier
	config   Config
	now      func() time.Time
}

func NewChallengeManager(
	store ChallengeStore,
	provider ChallengeProvider,
	verifier ChallengeVerifier,
	config Config,
) (*ChallengeManager, error) {
	if store == nil || provider == nil || verifier == nil || config.ManagedDomain == "" || config.ManagedZoneID == "" {
		return nil, errors.New("dnscontroller: invalid DNS challenge configuration")
	}
	return &ChallengeManager{store: store, provider: provider, verifier: verifier, config: config, now: time.Now}, nil
}

func (m *ChallengeManager) PresentSubject(ctx context.Context, subject controlstate.CertificateSubject, authorizationID string) error {
	_, err := m.reconcileSubject(ctx, subject, authorizationID, controlstate.ACMEAuthorizationPresenting)
	return err
}

func (m *ChallengeManager) VerifySubject(ctx context.Context, subject controlstate.CertificateSubject, authorizationID string) (bool, error) {
	return m.reconcileSubject(ctx, subject, authorizationID, controlstate.ACMEAuthorizationPresented)
}

func (m *ChallengeManager) CleanupSubject(ctx context.Context, subject controlstate.CertificateSubject, authorizationID string) error {
	_, err := m.reconcileSubject(ctx, subject, authorizationID, controlstate.ACMEAuthorizationCleaning)
	return err
}

func (m *ChallengeManager) reconcileSubject(ctx context.Context, subject controlstate.CertificateSubject, authorizationID string, state controlstate.ACMEAuthorizationState) (bool, error) {
	if !subject.Valid() {
		return false, controlstate.ErrDNSChallengeNotFound
	}
	started := time.Now()
	verified, err := m.reconcileContext(ctx, func() (controlstate.DNSChallengeContext, error) {
		challenge, err := m.store.GetDNSChallengeContextForSubject(ctx, subject, authorizationID)
		if err == nil && challenge.Subject != subject {
			return controlstate.DNSChallengeContext{}, controlstate.ErrDNSChallengeNotFound
		}
		return challenge, err
	}, state)
	stage := "provider"
	if state == controlstate.ACMEAuthorizationPresented {
		stage = "verify"
	} else if state == controlstate.ACMEAuthorizationCleaning {
		stage = "cleanup"
	}
	observeDNS(ctx, m.config.Observer, observability.CertificateDNSKind(ctx), stage, started, state != controlstate.ACMEAuthorizationPresented || verified, err)
	return verified, err
}

func (m *ChallengeManager) reconcileContext(ctx context.Context, load func() (controlstate.DNSChallengeContext, error), state controlstate.ACMEAuthorizationState) (bool, error) {
	initial, err := load()
	if err != nil {
		return false, err
	}
	recordName := "_acme-challenge." + strings.TrimPrefix(initial.Identifier, "*.")
	verified := false
	err = m.store.WithDNSRecordLock(ctx, recordName, func() error {
		challenge, err := load()
		if err != nil {
			return err
		}
		record, expected, err := m.recordForChallenge(ctx, challenge)
		if err != nil {
			return err
		}
		if challenge.State != state || record.RecordName != recordName {
			return terminalf("cannot reconcile DNS challenge in state %q for %q", challenge.State, record.RecordName)
		}
		verified, err = reconcileChallengeChange(ctx, m.store, m.provider, m.verifier, record, expected, string(state), m.now)
		return err
	})
	return verified, err
}

// the per-name lock orders every write and receipt for a shared TXT record,
// including wildcard and exact-name authorizations across control processes.
func reconcileChallengeChange(
	ctx context.Context, store ChallengeChangeStore, provider ChallengeProvider, verifier ChallengeVerifier,
	record ChallengeRecord, expected, state string, now func() time.Time,
) (bool, error) {
	values := slices.Clone(record.DesiredOwnedValues)
	slices.Sort(values)
	digest := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	zoneID := canonicalZoneID(record.ZoneID)
	change, found, err := store.GetDNSChallengeChange(ctx, zoneID, record.RecordName)
	if err != nil {
		return false, err
	}
	// do not rewrite a TXT record while its last Route 53 change is pending,
	// even if the desired values changed. a listing may show the new value before
	// DNS replicas have it; wait for the durable change receipt to complete.
	checkedReady := false
	if found {
		checkedReady, err = provider.ChangeReady(ctx, change.ChangeID)
		if err != nil {
			return false, err
		}
		if !checkedReady {
			if state == "cleaning" || change.DesiredDigest != digest {
				return false, ErrChallengePropagationPending
			}
			return false, nil
		}
	}
	if found && change.DesiredDigest == digest && change.CachePrepared && state == "presenting" {
		return false, nil
	}
	// the provider captures the actual previous RRset just before a write.
	// idempotent reads must not substitute the new TTL for that persisted bound.
	prepare := func(lifetime time.Duration) error {
		return store.PrepareDNSChallengeCache(ctx, zoneID, record.RecordName, digest, lifetime)
	}
	zone, err := provider.ReconcileChallenge(ctx, record, prepare)
	if err != nil {
		return false, err
	}
	if zone.ChangeID == "" && (!found || change.DesiredDigest != digest || !change.CachePrepared) && len(values) != 0 {
		// a Route 53 write may succeed before a crash or lost response. an
		// idempotent UPSERT obtains another durable receipt for the same values.
		// old receipts without a pre-write bound need a new fenced receipt too.
		zone, err = provider.RefreshChallenge(ctx, record, prepare)
		if err != nil {
			return false, err
		}
	}
	if zone.ChangeID != "" {
		if err := store.SaveDNSChallengeChange(ctx, zoneID, record.RecordName, digest, zone.ChangeID, now()); err != nil {
			return false, err
		}
		change, found = controlstate.DNSChallengeChange{DesiredDigest: digest, ChangeID: zone.ChangeID, CachePrepared: true}, true
		checkedReady = false
	}
	if state == "presenting" {
		if !found || change.DesiredDigest != digest {
			return false, errors.New("dnscontroller: challenge presentation has no Route 53 change receipt")
		}
		return false, nil
	}
	if state == "cleaning" && (!found || change.DesiredDigest != digest) {
		// an already absent record needs no further deletion. a later presentation
		// obtains its own change receipt before validation.
		return false, nil
	}
	if !found || change.DesiredDigest != digest {
		return false, errors.New("dnscontroller: challenge has no current Route 53 change receipt")
	}
	if !checkedReady {
		checkedReady, err = provider.ChangeReady(ctx, change.ChangeID)
		if err != nil {
			return false, err
		}
	}
	if !checkedReady {
		if state == "cleaning" {
			return false, ErrChallengePropagationPending
		}
		return false, nil
	}
	if state == "presented" {
		if !slices.Contains(values, expected) {
			return false, &challengeCacheInvalid{condition: "DNS challenge is not in the current presentation set"}
		}
		for _, value := range values {
			ready, err := verifier.VerifyChallenge(ctx, record.RecordName, value, zone.Nameservers)
			if err != nil || !ready {
				return false, err
			}
		}
		confirmedAt := now()
		readyAt, err := store.ConfirmDNSChallengeCache(ctx, zoneID, record.RecordName, digest, change.ChangeID, confirmedAt)
		return err == nil && !confirmedAt.Before(readyAt), err
	}
	return false, nil
}

func (m *ChallengeManager) recordForChallenge(ctx context.Context, challenge controlstate.DNSChallengeContext) (ChallengeRecord, string, error) {
	baseIdentifier := strings.TrimPrefix(challenge.Identifier, "*.")
	record := ChallengeRecord{
		ZoneDomain: challenge.CanonicalDomain, TeamID: challenge.TeamID, DomainID: challenge.DomainID,
		RecordName: "_acme-challenge." + baseIdentifier,
	}
	if challenge.CanonicalDomain == m.config.ManagedDomain &&
		(baseIdentifier == m.config.ManagedDomain || strings.HasSuffix(baseIdentifier, "."+m.config.ManagedDomain)) {
		record.ZoneID, record.ZoneDomain = m.config.ManagedZoneID, m.config.ManagedDomain
	} else {
		authority, err := m.store.GetDNSAuthority(ctx, challenge.DNSAuthorityReference)
		if errors.Is(err, controlstate.ErrDNSAuthorityInvalid) || errors.Is(err, controlstate.ErrDNSAuthorityNotFound) {
			return ChallengeRecord{}, "", terminalf("DNS challenge authority is not available")
		}
		if err != nil {
			return ChallengeRecord{}, "", err
		}
		if authority.State != controlstate.DNSAuthorityReady && !(authority.State == controlstate.DNSAuthorityReleasing && challenge.State == controlstate.ACMEAuthorizationCleaning) || authority.ProviderZoneID == "" ||
			authority.Reference != challenge.DNSAuthorityReference ||
			authority.TeamID != challenge.TeamID || authority.DomainID != challenge.DomainID ||
			authority.CanonicalDomain != challenge.CanonicalDomain ||
			baseIdentifier != authority.CanonicalDomain && !strings.HasSuffix(baseIdentifier, "."+authority.CanonicalDomain) {
			return ChallengeRecord{}, "", terminalf("DNS challenge authority is not available")
		}
		record.ZoneID, record.CustomZone = authority.ProviderZoneID, true
		record.AuthorityReference = authority.Reference
		if authority.DelegationSetID != "" {
			record.Nameservers = authority.Nameservers
			record.DelegationSetID = authority.DelegationSetID
		}
	}
	record.DesiredOwnedValues, record.PreviouslyOwnedValues = challengeTXTValues(challenge.Presentations)
	expected := challengeTXTValue(challenge.ChallengeDigest)
	return record, expected, nil
}

func challengeTXTValues(presentations []controlstate.DNSChallengePresentation) (desiredValues, ownedValues []string) {
	desired := make(map[string]struct{}, len(presentations))
	owned := make(map[string]struct{}, len(presentations))
	for _, presentation := range presentations {
		value := challengeTXTValue(presentation.ChallengeDigest)
		owned[value] = struct{}{}
		if presentation.Active {
			desired[value] = struct{}{}
		}
	}
	return mapKeys(desired), mapKeys(owned)
}

func challengeTXTValue(digest [32]byte) string {
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func mapKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	slices.Sort(result)
	return result
}
