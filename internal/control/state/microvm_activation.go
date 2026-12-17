package state

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/transport/microvm"
)

const (
	microVMLaunchWindow = 30 * time.Second
	microVMHardLimit    = 8 * time.Hour
	microVMActionDelay  = 10 * time.Second
)

var (
	ErrPublisherCapacity    = errors.New("publisher has no free streams")
	ErrPublisherUnavailable = errors.New("publisher is unavailable")
	ErrPublisherStarting    = errors.New("publisher is preparing the service")
	ErrLaunchUnknown        = errors.New("publisher launch could not be confirmed")
)

// only the dispatch owner receives a launcher address. an existing VM ID
// authorizes observation only. neither value crosses the visitor boundary.
type MicroVMDemand struct {
	AssignmentID, ActivationID string
	Reference                  string
	LauncherARN, Region        string
	MicroVMID                  string
	Draining                   bool
	LaunchBefore               time.Time
}

func (*MicroVMDemand) Error() string { return "on-demand publisher is starting" }

// the caller has authorized this visitor under the service owner guard.
// serialize cold demand on one assignment, never on the whole integration.
// a live but unusable run (including a full or draining one) is not a cold start.
func requestMicroVM(ctx context.Context, tx pgx.Tx, service string, subject VisitorSubject, clock authorizationClock, authorizedUntil time.Time) (*MicroVMDemand, error) {
	var demand MicroVMDemand
	var launcher, region string
	err := tx.QueryRow(ctx, `SELECT a.id,proof.id,proof.launcher_arn,i.region
		FROM control.applied_project_services b
		JOIN control.deployments e ON e.id=b.deployment_id AND e.deleted_at IS NULL
		JOIN control.integration_assignments a ON a.environment_id=e.id AND a.revoked_at IS NULL
		JOIN control.integrations i ON i.id=a.integration_id AND i.removed_at IS NULL AND i.compute='microvm'
		JOIN control.integration_installations proof ON proof.id=i.installation_id
		WHERE b.service_id=$1 FOR UPDATE OF a`, service).Scan(&demand.AssignmentID, &demand.Reference, &launcher, &region)
	if err != nil {
		return nil, publisherLookupError(err, ErrServiceAccess)
	}
	var busy, preparing, live bool
	if err = tx.QueryRow(ctx, `SELECT count(*)>0,
		count(*) FILTER (WHERE w.service_run_id IS NULL AND r.state IN ('prepared','starting'))>0,
		count(*) FILTER (WHERE w.service_run_id IS NULL AND r.state='ready' AND r.healthy AND
			GREATEST(r.reported_streams,(SELECT count(*) FROM control.service_visitor_capacity c
				WHERE c.service_run_id=r.id AND c.closed_at IS NULL AND c.valid_until>$2))>=r.stream_capacity)>0
		FROM control.service_runs r LEFT JOIN control.service_run_withdrawals w ON w.service_run_id=r.id
		WHERE r.service_id=$1 AND r.closed_at IS NULL AND r.publisher_expires_at>$2`,
		service, clock.current()).Scan(&live, &preparing, &busy); err != nil {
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
	var nextAction time.Time
	err = tx.QueryRow(ctx, `SELECT id,launch_before,draining_at IS NOT NULL,COALESCE(microvm_id,''),next_action_at
		FROM control.microvm_activations WHERE assignment_id=$1 AND terminated_at IS NULL FOR UPDATE`,
		demand.AssignmentID).Scan(&demand.ActivationID, &demand.LaunchBefore, &demand.Draining, &demand.MicroVMID, &nextAction)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	now := clock.current()
	if demand.ActivationID != "" && !now.Before(demand.LaunchBefore.Add(microVMHardLimit)) {
		// even a lost response may have started the VM in the last instant
		// of the launch window. suspended time counts against the AWS limit.
		if _, err = tx.Exec(ctx, `UPDATE control.microvm_activations SET terminated_at=$2 WHERE id=$1`, demand.ActivationID, now); err != nil {
			return nil, err
		}
		demand = MicroVMDemand{AssignmentID: demand.AssignmentID, Reference: demand.Reference}
	}
	// a restored request after a dropped response can repeat only the same
	// instruction, within the original launch window. a known VM is observed
	// only after that window, so no delayed start can follow a terminal reply.
	start := demand.MicroVMID == ""
	if start && demand.ActivationID != "" && !now.Before(demand.LaunchBefore) {
		return nil, ErrLaunchUnknown
	}
	if !now.Before(nextAction) && (start || !now.Before(demand.LaunchBefore)) {
		if start {
			// do not wake compute if placement is already impossible. actual
			// slot reservation still takes place under the run owner's locks.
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
		}
		demand.LauncherARN, demand.Region = launcher, region
	}
	if demand.ActivationID == "" {
		demand.ActivationID, err = opaqueid.New(opaqueid.ActivationPrefix)
		if err != nil {
			return nil, err
		}
		demand.LaunchBefore = now.Add(microVMLaunchWindow).Truncate(time.Second)
		if _, err = tx.Exec(ctx, `INSERT INTO control.microvm_activations(id,assignment_id,requested_at,launch_before,next_action_at)
			VALUES ($1,$2,$3,$4,$5)`, demand.ActivationID, demand.AssignmentID, now, demand.LaunchBefore, now.Add(microVMActionDelay)); err != nil {
			return nil, err
		}
	} else if demand.LauncherARN != "" {
		if _, err = tx.Exec(ctx, `UPDATE control.microvm_activations SET next_action_at=$2 WHERE id=$1`,
			demand.ActivationID, now.Add(microVMActionDelay)); err != nil {
			return nil, err
		}
	}
	if !demand.Draining {
		_, err = tx.Exec(ctx, `INSERT INTO control.microvm_service_demand(service_id,activation_id,requested_at)
		VALUES ($1,$2,$3) ON CONFLICT (service_id) DO UPDATE SET
		activation_id=excluded.activation_id,requested_at=excluded.requested_at
		WHERE microvm_service_demand.activation_id<>excluded.activation_id
			OR microvm_service_demand.requested_at<excluded.requested_at-interval '1 second'`,
			service, demand.ActivationID, now)
		if err != nil {
			return nil, err
		}
	}
	until, _, err := VisitorSubjectAccess(ctx, tx, service, subject, clock.current())
	if err != nil {
		return nil, err
	}
	if !minTime(authorizedUntil, until).After(clock.current()) || start && !demand.LaunchBefore.After(clock.current()) {
		return nil, ErrServiceAccess
	}
	return &demand, nil
}

// record the AWS identity from the paired launcher response, never a guest's
// self-reported identity. duplicate responses must agree on the exact VM.
func (d *Database) RecordMicroVMLaunch(ctx context.Context, demand MicroVMDemand, vm string) error {
	if !microvm.ValidID(vm) || demand.LauncherARN == "" || demand.MicroVMID != "" {
		return ErrServiceAccess
	}
	tag, err := d.pool.Exec(ctx, `UPDATE control.microvm_activations v SET microvm_id=$3
		FROM control.integration_assignments a JOIN control.integrations i ON i.id=a.integration_id
		JOIN control.integration_installations proof ON proof.id=i.installation_id
		WHERE v.id=$1 AND a.id=$2 AND a.id=v.assignment_id AND proof.launcher_arn=$4 AND i.region=$5
		AND v.launch_before=$6 AND proof.id=$7 AND v.terminated_at IS NULL AND (v.microvm_id IS NULL OR v.microvm_id=$3)`,
		demand.ActivationID, demand.AssignmentID, vm, demand.LauncherARN, demand.Region, demand.LaunchBefore, demand.Reference)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrServiceAccess
	}
	return err
}

// derive the activation entirely from the assignment token. lock it before
// the publisher identity, as registration does, then recheck authority.
// only a terminal AWS observation can free the slot before the hard limit.
func (d *Database) FinishPublisherActivation(ctx context.Context, token string, now time.Time) (retErr error) {
	clock := newAuthorizationClock(now)
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(ctx, tx, "finish publisher activation", &retErr)()
	q := controlstatedb.New(tx)
	p, err := d.authenticatePublisherAccess(ctx, q, token, "", clock.current(), false)
	if err != nil {
		return err
	}
	var activation string
	err = tx.QueryRow(ctx, `SELECT v.id FROM control.integration_publisher_scopes s
		JOIN control.integration_publishers p USING(publisher_identity_id)
		JOIN control.microvm_activations v ON v.id=p.activation_id AND v.assignment_id=s.assignment_id AND v.microvm_id=p.compute_id
		WHERE s.grant_id=$1 AND p.publisher_identity_id=$2 AND p.key_id=$3
		AND v.terminated_at IS NULL AND v.draining_at IS NULL FOR UPDATE OF v`, p.GrantID, p.ID, p.KeyID).Scan(&activation)
	if err != nil {
		return publisherLookupError(err, ErrPublisherIdentity)
	}
	if _, err = d.authenticatePublisherAccess(ctx, q, token, "", clock.current(), true); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE control.microvm_activations SET draining_at=$2 WHERE id=$1`, activation, clock.current())
	if err == nil && tag.RowsAffected() != 1 {
		return ErrPublisherIdentity
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// only a verified terminal AWS observation for this exact activation can
// release it early. a terminate request or an unknown status is insufficient.
func (d *Database) ConfirmMicroVMTermination(ctx context.Context, assignment, activation, vm string, now time.Time) error {
	tag, err := d.pool.Exec(ctx, `UPDATE control.microvm_activations SET terminated_at=COALESCE(terminated_at,$4)
		WHERE assignment_id=$1 AND id=$2 AND microvm_id=$3 AND launch_before<=$4`,
		assignment, activation, vm, now)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrServiceAccess
	}
	return err
}
