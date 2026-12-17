package state

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

var (
	ErrPublisherCapacity    = errors.New("publisher has no free streams")
	ErrPublisherUnavailable = errors.New("publisher is unavailable")
	ErrPublisherStarting    = errors.New("publisher is preparing the service")
)

// only the transaction that wins the dispatch slot receives the launcher
// address. this is a request for capacity, never proof of a task's identity.
type PublisherDemand struct {
	AssignmentID, ActivationID     string
	Reference, LauncherARN, Region string
	LaunchBefore                   time.Time
}

func (*PublisherDemand) Error() string { return "on-demand publisher is starting" }

// the caller holds service admission. share the assignment guard with
// registration and serialize only competing wakes for the same integration.
func requestPublisher(ctx context.Context, tx pgx.Tx, service string, clock authorizationClock, recheck func(string) error) (*PublisherDemand, error) {
	var demand PublisherDemand
	var integration, launcher string
	err := tx.QueryRow(ctx, `SELECT a.id,i.id,proof.id,proof.launcher_arn,i.region
		FROM control.applied_project_services b
		JOIN control.deployments e ON e.id=b.deployment_id AND e.deleted_at IS NULL
		JOIN control.integration_assignments a ON a.environment_id=e.id AND a.revoked_at IS NULL
		JOIN control.integrations i ON i.id=a.integration_id AND i.removed_at IS NULL
		JOIN control.integration_installations proof ON proof.id=i.installation_id AND proof.launcher_arn<>'' AND proof.launcher_enabled
		WHERE b.service_id=$1 FOR SHARE OF a,proof`, service).Scan(&demand.AssignmentID, &integration, &demand.Reference, &launcher, &demand.Region)
	if err != nil {
		return nil, publisherLookupError(err, ErrServiceAccess)
	}
	// after both connections close, a formerly ready run returns to
	// 'starting'. its lease can outlive a stopped task by most of the
	// visitor's deadline. let the launcher check capacity in that case.
	var busy, preparing, live bool
	if err = tx.QueryRow(ctx, `SELECT count(*)>0,
		count(*) FILTER (WHERE r.state IN ('prepared','starting'))>0,
		count(*) FILTER (WHERE r.state='ready' AND r.healthy AND
			GREATEST(r.reported_streams,(SELECT count(*) FROM control.service_visitor_capacity c
				WHERE c.service_run_id=r.id AND c.closed_at IS NULL AND c.valid_until>$2))>=r.stream_capacity)>0
		FROM control.service_runs r WHERE r.service_id=$1 AND r.closed_at IS NULL AND r.publisher_expires_at>$2
		AND (r.ready_at IS NULL OR EXISTS (
			SELECT 1 FROM control.service_connection_slots slot
			JOIN control.relay_leases lease USING(relay_id,relay_run_id,relay_lease_revision,relay_service_id)
			WHERE slot.service_run_id=r.id AND slot.state IN ('connected','ready') AND slot.session_open
				AND lease.lease_expires_at>$2 AND NOT lease.draining))
		AND EXISTS (SELECT 1 FROM control.publisher_service_permission(r.publisher_identity_id,r.publisher_grant_id,r.service_id,$2))
		AND NOT EXISTS (SELECT 1 FROM control.service_run_withdrawals w WHERE w.service_run_id=r.id)`,
		service, clock.current()).Scan(&live, &preparing, &busy); err != nil {
		return nil, err
	}
	if err = recheck(demand.AssignmentID); err != nil {
		return nil, err
	}
	switch {
	case busy:
		return nil, ErrPublisherCapacity
	case preparing:
		return nil, ErrPublisherStarting
	case live:
		return nil, ErrPublisherUnavailable
	}
	q := controlstatedb.New(tx)
	if err = requireNewServiceWork(ctx, q, MaintenanceControlServiceRunCreation); err != nil {
		return nil, err
	}
	// a second service or environment can join a wake without taking a
	// write lock. retries are bounded by the same installation-wide window.
	const current = `SELECT id,launch_before FROM control.publisher_activations WHERE integration_id=$1`
	now := clock.current()
	err = tx.QueryRow(ctx, current, integration).Scan(&demand.ActivationID, &demand.LaunchBefore)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if !demand.LaunchBefore.After(now) {
		candidates, err := q.ReadRelayPlacementCandidates(ctx, timestamptz(now))
		if err != nil {
			return nil, err
		}
		free := 0
		for _, candidate := range candidates {
			if candidate.Assignments < candidate.Capacity {
				free++
			}
		}
		if free < 2 {
			return nil, ErrInsufficientRelayServices
		}
		id, err := opaqueid.New(opaqueid.ActivationPrefix)
		if err != nil {
			return nil, err
		}
		err = tx.QueryRow(ctx, `INSERT INTO control.publisher_activations(integration_id,id,requested_at,launch_before)
			VALUES ($1,$2,$3,$4) ON CONFLICT (integration_id) DO UPDATE
			SET id=excluded.id,requested_at=excluded.requested_at,launch_before=excluded.launch_before
			WHERE publisher_activations.launch_before<=excluded.requested_at RETURNING id,launch_before`,
			integration, id, now, now.Add(30*time.Second).Truncate(time.Second)).Scan(&demand.ActivationID, &demand.LaunchBefore)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, current, integration).Scan(&demand.ActivationID, &demand.LaunchBefore)
		} else if err == nil {
			demand.LauncherARN = launcher
		}
		if err != nil {
			return nil, err
		}
	}
	if err = recheck(demand.AssignmentID); err != nil {
		return nil, err
	}
	if !demand.LaunchBefore.After(clock.current()) {
		return nil, ErrPublisherStarting
	}
	return &demand, nil
}
