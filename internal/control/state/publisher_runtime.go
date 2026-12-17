package state

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

var ErrPublisherRuntimeStale = errors.New("publisher runtime has been replaced or stopped")

type PublisherRuntimeRequest struct {
	PublisherIdentityID string
	ScopeID             string
	ProcessRunID        string
	Action              string
	Assertion           string
	Audience            string
	SourceIP            string
	ExpectedEpoch       int64
	Now                 time.Time
}

type PublisherRuntimeResponse struct {
	Epoch          int64      `json:"epoch,string"`
	LeaseExpiresAt *time.Time `json:"lease_expires_at,omitempty"`
}

type PublisherRuntimeStatus struct {
	PublisherIdentityID string     `json:"publisher_identity_id"`
	TeamID              string     `json:"team_id"`
	ProcessRunID        string     `json:"process_run_id"`
	Epoch               int64      `json:"epoch,string"`
	Evidence            string     `json:"evidence"`
	AddressFamily       string     `json:"address_family"`
	StartedAt           time.Time  `json:"started_at"`
	ObservedAt          time.Time  `json:"observed_at"`
	LastSeenAt          time.Time  `json:"last_seen_at"`
	LeaseExpiresAt      time.Time  `json:"lease_expires_at"`
	StoppedAt           *time.Time `json:"stopped_at,omitempty"`
	Active              bool       `json:"active"`
}

// PublisherRuntime records what control observed. only a verified registration
// can renew an integration publisher or change its assignments.
func (d *Database) PublisherRuntime(ctx context.Context, r PublisherRuntimeRequest) (result PublisherRuntimeResponse, retErr error) {
	clock := newAuthorizationClock(r.Now)
	started := time.Now()
	operation := observability.OpPublisherRuntimeInvalid
	switch r.Action {
	case "inspect":
		operation = observability.OpPublisherRuntimeInspect
	case "start":
		operation = observability.OpPublisherRuntimeStart
	case "renew":
		operation = observability.OpPublisherRuntimeRenew
	case "stop":
		operation = observability.OpPublisherRuntimeStop
	}
	ctx, finish := d.observeOperation(ctx, operation)
	defer func() {
		err := retErr
		result := observability.ErrorOutcome(err)
		var reason observability.DomainReason
		switch {
		case errors.Is(err, ErrPublisherRuntimeStale):
			reason = observability.ReasonStale
			observability.MarkReason(ctx, reason)
			result = observability.Rejected
			err = failure.Wrap("observe publisher runtime", failure.ServerConflict, err)
		case errors.Is(err, ErrPublisherIdentity):
			result = observability.Denied
			err = failure.Wrap("observe publisher runtime", failure.Authentication, err)
		}
		observability.ObservePublisherRuntime(ctx, r.Action, result, reason, time.Since(started))
		finish(err)
	}()
	run, err := hex.DecodeString(r.ProcessRunID)
	if err != nil || len(run) != 16 || hex.EncodeToString(run) != r.ProcessRunID || r.ExpectedEpoch < 0 || r.ExpectedEpoch == math.MaxInt64 || (r.Action != "inspect" && r.Action != "start" && r.Action != "renew" && r.Action != "stop") {
		return result, ErrPublisherIdentity
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "observe publisher runtime", &retErr)()
	q := controlstatedb.New(tx)
	var team string
	if err = tx.QueryRow(ctx, `SELECT team_id FROM control.publisher_identities p WHERE id=$1 AND team_id IS NOT NULL
		AND NOT EXISTS(SELECT 1 FROM control.deployment_publisher_members m WHERE m.publisher_identity_id=p.id)`, r.PublisherIdentityID).Scan(&team); err != nil {
		return result, publisherLookupError(err, ErrPublisherIdentity)
	}
	if _, err = q.LockLocalTeamForSession(ctx, team); err != nil {
		return result, publisherLookupError(err, ErrPublisherIdentity)
	}
	i, err := q.LockPublisherIdentity(ctx, r.PublisherIdentityID)
	if err != nil {
		return result, err
	}
	if i.RevokedAt.Valid || i.Kind == "guest" {
		return result, ErrPublisherIdentity
	}
	g, err := q.GetPublisherGrant(ctx, controlstatedb.GetPublisherGrantParams{ID: r.ScopeID, PublisherIdentityID: i.ID})
	if err != nil {
		return result, publisherLookupError(err, ErrPublisherIdentity)
	}
	if _, err := d.currentPublisher(ctx, q, i, g, "", clock.current()); err != nil {
		return result, err
	}
	if g.Kind == DeploymentCredentialGrant && i.Kind != "run" {
		return result, ErrPublisherIdentity
	}
	kid, err := publisherproof.KeyID(r.Assertion)
	if err != nil {
		return result, ErrPublisherIdentity
	}
	k, err := q.GetPublisherKey(ctx, controlstatedb.GetPublisherKeyParams{ID: kid, PublisherIdentityID: i.ID})
	if err != nil {
		return result, publisherLookupError(err, ErrPublisherIdentity)
	}
	if k.RetiredAt.Valid || k.SigningAlgorithm != publisherproof.Algorithm {
		return result, ErrPublisherIdentity
	}
	a, err := publisherproof.Verify(r.Assertion, i.ID, kid, publisherproof.RuntimeScope(r.ScopeID, r.Action, r.ProcessRunID, r.ExpectedEpoch, ""), r.Audience, k.PublicKey, clock.current())
	if err != nil {
		return result, ErrPublisherIdentity
	}
	identity := observability.Identity{TeamID: team, PublisherIdentityID: i.ID}
	ctx = observability.AuthenticatedServerScope(ctx, identity, observability.Fields{Component: "control"})
	claimed, err := q.ClaimPublisherAssertion(ctx, controlstatedb.ClaimPublisherAssertionParams{PublisherIdentityID: i.ID, AssertionID: a.ID, ExpiresAt: timestamptz(a.Until)})
	if err != nil {
		return result, err
	}
	if claimed != 1 || !a.Until.After(clock.current()) {
		return result, ErrPublisherIdentity
	}
	current, err := q.GetPublisherRuntime(ctx, i.ID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return result, err
	}
	result.Epoch = current.Epoch
	if r.Action == "inspect" {
		return result, tx.Commit(ctx)
	}
	_, family := publicPublisherAddress(r.SourceIP)
	until := r.Now.Add(2 * time.Minute)
	if g.ExpiresAt.Valid {
		until = minTime(until, g.ExpiresAt.Time)
	}
	if r.Action == "start" {
		if current.ProcessRunID == r.ProcessRunID && current.Epoch == r.ExpectedEpoch+1 && current.ScopeID == r.ScopeID && current.KeyID == kid && !current.StoppedAt.Valid {
			// a fresh one-use proof may recover a lost start reply. it must not
			// change the original observation or extend an expired lease.
		} else {
			if current.Epoch != r.ExpectedEpoch || current.ProcessRunID == r.ProcessRunID {
				return result, ErrPublisherRuntimeStale
			}
			current, err = q.StartPublisherRuntime(ctx, controlstatedb.StartPublisherRuntimeParams{PublisherIdentityID: i.ID, TeamID: team, KeyID: kid, ScopeID: r.ScopeID, ProcessRunID: r.ProcessRunID, Epoch: r.ExpectedEpoch + 1, AddressFamily: family, Now: timestamptz(r.Now), LeaseExpiresAt: timestamptz(until)})
		}
	} else {
		if current.ProcessRunID != r.ProcessRunID || current.Epoch != r.ExpectedEpoch || current.ScopeID != r.ScopeID || current.KeyID != kid || r.Action == "renew" && current.StoppedAt.Valid {
			return result, ErrPublisherRuntimeStale
		}
		if r.Action == "renew" {
			current, err = q.RenewPublisherRuntime(ctx, controlstatedb.RenewPublisherRuntimeParams{PublisherIdentityID: i.ID, ProcessRunID: r.ProcessRunID, Epoch: r.ExpectedEpoch, AddressFamily: family, Now: timestamptz(r.Now), LeaseExpiresAt: timestamptz(until)})
		} else {
			current, err = q.StopPublisherRuntime(ctx, controlstatedb.StopPublisherRuntimeParams{PublisherIdentityID: i.ID, ProcessRunID: r.ProcessRunID, Epoch: r.ExpectedEpoch, Now: timestamptz(r.Now)})
		}
	}
	if err != nil {
		return result, err
	}
	result.Epoch, result.LeaseExpiresAt = current.Epoch, &current.LeaseExpiresAt.Time
	if err = q.FlushChangePublications(ctx); err != nil {
		return PublisherRuntimeResponse{}, err
	}
	if !a.Until.After(clock.current()) {
		return PublisherRuntimeResponse{}, ErrPublisherIdentity
	}
	if _, err := d.currentPublisher(ctx, q, i, g, "", clock.current()); err != nil {
		return PublisherRuntimeResponse{}, err
	}
	return result, tx.Commit(ctx)
}

func publisherRuntimeStatus(ctx context.Context, q *controlstatedb.Queries, id string, now time.Time) (*PublisherRuntimeStatus, error) {
	r, err := q.GetPublisherRuntime(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	active, err := q.PublisherRuntimeActive(ctx, controlstatedb.PublisherRuntimeActiveParams{PublisherIdentityID: id, ProcessRunID: r.ProcessRunID, Epoch: r.Epoch, Now: timestamptz(now)})
	if err != nil {
		return nil, err
	}
	s := &PublisherRuntimeStatus{PublisherIdentityID: id, TeamID: r.TeamID, ProcessRunID: r.ProcessRunID, Epoch: r.Epoch, Evidence: r.Evidence, AddressFamily: r.AddressFamily, StartedAt: r.StartedAt.Time, ObservedAt: r.ObservedAt.Time, LastSeenAt: r.LastSeenAt.Time, LeaseExpiresAt: r.LeaseExpiresAt.Time, Active: active}
	if r.StoppedAt.Valid {
		s.StoppedAt = &r.StoppedAt.Time
	}
	return s, nil
}
