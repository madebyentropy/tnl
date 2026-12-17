package state

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type DeploymentPublisherServiceAssignment struct {
	PreferredRegions []string                    `json:"preferred_regions,omitempty"`
	Service          string                      `json:"service"`
	ServiceID        string                      `json:"service_id"`
	GrantID          string                      `json:"grant_id"`
	TrustRevision    int64                       `json:"trust_revision,string"`
	Configuration    ProjectServiceConfiguration `json:"configuration"`
}

// VerifiedPublisher binds a fresh signing key to a verified provider instance.
// the verifier, not the publisher request, supplies the identity and deadlines.
type VerifiedPublisher struct {
	IntegrationID, ResourceID, RuntimeIdentity string
	Compute, ComputeID, ActivationID           string
	App                                        *controlv1.IntegrationAppSelection
	PublicKey                                  publisherproof.PublicKey
	VerifiedAt, ExpiresAt                      time.Time
}

type IntegrationPublisher struct {
	ID, KeyID, DisplayID, TeamID, Team string
	ExpiresAt                          time.Time
	Assignments                        []PublisherAssignment
}

// page by process before counting services so a publisher serving several
// projects appears once, and a warm publisher with no assignments still appears.
func (d *Database) ListIntegrationPublishers(ctx context.Context, team, actor, id, cursor string, now time.Time) (controlv1.IntegrationPublisherPage, error) {
	var page controlv1.IntegrationPublisherPage
	kind := "integration-publishers/v1/" + id
	after, err := decodeDiscoveryCursor(cursor, kind, team, actor)
	if err != nil || after != "" && !naming.ValidPublisherDisplayID(after) {
		return page, ErrDiscoveryCursor
	}
	err = d.editIntegration(ctx, team, actor, now, func(e *integrationEdit) error {
		var current string
		if err := e.tx.QueryRow(ctx, `SELECT id FROM control.integrations
			WHERE id=$1 AND team_id=$2 AND removed_at IS NULL FOR SHARE`, id, team).Scan(&current); err != nil {
			return publisherLookupError(err, ErrServiceAccess)
		}
		rows, err := e.tx.Query(ctx, `WITH live AS (
			SELECT p.publisher_identity_id,p.display_id,p.app_assignment_id,v.draining_at
			FROM control.integration_publishers p
			JOIN control.publisher_identities i ON i.id=p.publisher_identity_id AND i.revoked_at IS NULL
			JOIN control.publisher_identity_keys k ON k.id=p.key_id AND k.retired_at IS NULL
			LEFT JOIN control.microvm_activations v ON v.id=p.activation_id
			WHERE p.integration_id=$1 AND p.lease_expires_at>$2 AND p.display_id>$3
			AND (p.activation_id IS NULL OR (v.terminated_at IS NULL AND v.launch_before+$4::interval>$2))
			ORDER BY p.display_id LIMIT 101
		), bindings AS (
			SELECT p.display_id,b.service_id,r.id AS run_id,r.state,r.healthy,r.certificate_expires_at,
				LEAST(r.publisher_expires_at,r.serving_until,
					CASE WHEN r.state='prepared' THEN r.preparation_expires_at END) AS valid_until,
				w.drain_until,connections.n,
				r.id IS NULL AND EXISTS(SELECT 1 FROM control.service_runs closed
					WHERE closed.service_id=b.service_id AND closed.publisher_identity_id=p.publisher_identity_id
					AND closed.publisher_grant_id=s.grant_id AND closed.closed_at IS NOT NULL) AS stopped
			FROM live p
			JOIN control.integration_publisher_scopes s USING(publisher_identity_id)
			JOIN control.integration_assignments a ON a.id=s.assignment_id AND a.revoked_at IS NULL
			JOIN control.applied_project_services b ON b.deployment_id=a.environment_id
			LEFT JOIN control.service_runs r ON r.service_id=b.service_id AND r.publisher_identity_id=p.publisher_identity_id
				AND r.publisher_grant_id=s.grant_id AND r.closed_at IS NULL
			LEFT JOIN control.service_run_withdrawals w ON w.service_run_id=r.id
			CROSS JOIN LATERAL (
				SELECT count(*) AS n FROM control.service_connection_slots slot
				JOIN control.relay_leases l USING(relay_id,relay_run_id,relay_lease_revision,relay_service_id)
				WHERE slot.service_run_id=r.id AND slot.state='ready' AND slot.session_open
				AND l.lease_expires_at>$2 AND l.serving_until>$2 AND NOT l.draining
			) connections
			WHERE (p.app_assignment_id IS NULL OR r.id IS NOT NULL)
			AND EXISTS(SELECT 1 FROM control.publisher_service_permission(p.publisher_identity_id,s.grant_id,b.service_id,$2))
		)
		SELECT p.display_id,CASE
			WHEN p.draining_at IS NOT NULL OR bool_or(b.drain_until>$2 AND b.valid_until>$2) THEN 'draining'
			WHEN count(b.service_id)=0 THEN 'idle'
			WHEN bool_or(b.stopped OR b.valid_until<=$2 OR b.drain_until IS NOT NULL OR b.state='ready' AND
				(NOT b.healthy OR b.certificate_expires_at IS NULL OR b.certificate_expires_at<=$2 OR b.n=0)) THEN 'unavailable'
			WHEN bool_or(b.run_id IS NULL OR b.state IN ('prepared','starting')) THEN 'preparing'
			WHEN bool_and(b.state='ready') THEN 'ready'
			ELSE 'unavailable' END,
			count(b.service_id),COALESCE(sum(b.n) FILTER (WHERE b.valid_until>$2),0)::bigint
		FROM live p LEFT JOIN bindings b USING(display_id)
		GROUP BY p.display_id,p.draining_at ORDER BY p.display_id`, current, e.clock.current(), after, microVMHardLimit)
		if err != nil {
			return err
		}
		page.Publishers, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (controlv1.IntegrationPublisherObservation, error) {
			var p controlv1.IntegrationPublisherObservation
			err := row.Scan(&p.Publisher, &p.State, &p.Services, &p.Connections)
			return p, err
		})
		if err == nil && len(page.Publishers) > 100 {
			page.Publishers = page.Publishers[:100]
			next := encodeDiscoveryCursor(discoveryCursor{Kind: kind, Team: team, Actor: actor, After: page.Publishers[99].Publisher})
			page.NextCursor = &next
		}
		return err
	})
	return page, err
}

// report saved observations only. do not run visitor selection, reserve a
// stream or dispatch a VM to answer a status request.
func environmentPublishers(ctx context.Context, tx pgx.Tx, assignment string, now time.Time) ([]controlv1.EnvironmentPublisher, error) {
	rows, err := tx.Query(ctx, `SELECT b.service,live.display_id,
		CASE WHEN w.drain_until>$2 AND r.publisher_expires_at>$2 AND r.serving_until>$2 THEN w.drain_until END,
		CASE
			WHEN v.draining_at IS NOT NULL THEN 'draining'
			WHEN i.compute='microvm' AND demand.service_id IS NULL THEN 'idle'
			WHEN live.display_id IS NULL AND v.id IS NOT NULL AND v.launch_before>$2 THEN 'starting'
			WHEN r.publisher_expires_at<=$2 OR r.serving_until<=$2 OR r.state='prepared' AND r.preparation_expires_at<=$2 THEN 'unavailable'
			WHEN w.drain_until>$2 THEN 'draining'
			WHEN live.display_id IS NULL OR w.drain_until IS NOT NULL THEN 'unavailable'
			WHEN r.id IS NULL AND EXISTS(SELECT 1 FROM control.service_runs closed
				WHERE closed.service_id=b.service_id AND closed.publisher_identity_id=live.publisher_identity_id
				AND closed.publisher_grant_id=live.grant_id AND closed.closed_at IS NOT NULL) THEN 'stopped'
			WHEN r.id IS NULL OR r.state IN ('prepared','starting') THEN 'preparing'
			WHEN NOT r.healthy OR r.state<>'ready' OR r.certificate_expires_at IS NULL OR r.certificate_expires_at<=$2 THEN 'unavailable'
			WHEN GREATEST(r.reported_streams,(SELECT count(*) FROM control.service_visitor_capacity c
				WHERE c.service_run_id=r.id AND c.closed_at IS NULL AND c.valid_until>$2))>=r.stream_capacity THEN 'capacity'
			ELSE COALESCE((SELECT CASE WHEN bool_or(l.reported_streams<l.stream_capacity) THEN 'ready'
					WHEN count(*)>0 THEN 'capacity' END
				FROM control.service_connection_slots s
				JOIN control.relay_leases l USING(relay_id,relay_run_id,relay_lease_revision,relay_service_id)
				WHERE s.service_run_id=r.id AND s.state='ready' AND s.session_open
				AND l.lease_expires_at>$2 AND l.serving_until>$2 AND NOT l.draining),'unavailable')
		END
		FROM control.integration_assignments a
		JOIN control.integrations i ON i.id=a.integration_id AND i.removed_at IS NULL
		JOIN control.applied_project_services b ON b.deployment_id=a.environment_id
		LEFT JOIN control.microvm_activations v ON v.assignment_id=a.id AND v.terminated_at IS NULL AND v.launch_before+$3::interval>$2
		LEFT JOIN control.microvm_service_demand demand ON demand.activation_id=v.id AND demand.service_id=b.service_id
		LEFT JOIN LATERAL (
			SELECT p.display_id,p.publisher_identity_id,scope.grant_id FROM control.integration_publisher_scopes scope
			JOIN control.integration_publishers p USING(publisher_identity_id,integration_id)
			WHERE scope.assignment_id=a.id AND p.lease_expires_at>$2
			AND (p.app_assignment_id IS NULL OR EXISTS(SELECT 1 FROM control.service_runs app
				WHERE app.publisher_identity_id=p.publisher_identity_id AND app.publisher_grant_id=scope.grant_id
				AND app.service_id=b.service_id AND app.closed_at IS NULL))
			AND EXISTS(SELECT 1 FROM control.publisher_service_permission(p.publisher_identity_id,scope.grant_id,b.service_id,$2))
		) live ON true
		LEFT JOIN control.service_runs r ON r.publisher_identity_id=live.publisher_identity_id AND r.service_id=b.service_id
			AND r.publisher_grant_id=live.grant_id AND r.closed_at IS NULL
		LEFT JOIN control.service_run_withdrawals w ON w.service_run_id=r.id
		WHERE a.id=$1 AND a.revoked_at IS NULL
		ORDER BY b.service,live.display_id`, assignment, now, microVMHardLimit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (controlv1.EnvironmentPublisher, error) {
		var p controlv1.EnvironmentPublisher
		err := row.Scan(&p.Service, &p.Publisher, &p.DrainUntil, &p.State)
		return p, err
	})
}

type PublisherAssignment struct {
	ID, GrantID, EnvironmentID, Project, Name string
}

type PublisherInstallation struct {
	IntegrationID, Provider, Compute, AccountID, Region         string
	ResourceID, RuntimeIdentity, RuntimeRoleID, ComputeResource string
	MicroVMID, RegisteredComputeID                              string
	Pending                                                     bool
}

// read the immutable pairing before any provider I/O. registration rechecks
// the integration, activation and original lease after verification.
func (d *Database) PublisherInstallation(ctx context.Context, reference, activation string, key publisherproof.PublicKey) (p PublisherInstallation, err error) {
	digest := sha256.Sum256(key)
	err = d.pool.QueryRow(ctx, `SELECT i.id,i.provider,i.compute,i.account_id,i.region,
		s.resource_id,s.runtime_identity,s.runtime_role_id,s.compute_resource,
		COALESCE(v.microvm_id,''),COALESCE(p.compute_id,'')
		FROM control.integrations i
		JOIN control.integration_installations s ON s.id=i.installation_id
		LEFT JOIN control.integration_publishers p ON p.integration_id=i.id AND p.key_digest=$3
		LEFT JOIN control.microvm_activations v ON v.id=$2 AND v.terminated_at IS NULL AND v.draining_at IS NULL
		WHERE i.installation_id=$1 AND i.removed_at IS NULL AND
		((i.compute<>'microvm' AND $2='') OR (i.compute='microvm' AND v.microvm_id IS NOT NULL
		 AND EXISTS(SELECT 1 FROM control.integration_assignments a WHERE a.id=v.assignment_id
		 AND a.integration_id=i.id AND a.revoked_at IS NULL)))`, reference, activation, digest[:]).
		Scan(&p.IntegrationID, &p.Provider, &p.Compute, &p.AccountID, &p.Region, &p.ResourceID, &p.RuntimeIdentity, &p.RuntimeRoleID, &p.ComputeResource, &p.MicroVMID, &p.RegisteredComputeID)
	if errors.Is(err, pgx.ErrNoRows) && activation == "" {
		// a new ECS service has to start before CloudFormation can return
		// its setup URL. verify the task even while it has no authority.
		err = d.pool.QueryRow(ctx, `SELECT s.provider,s.compute,s.account_id,s.region,
			s.resource_id,s.runtime_identity,s.runtime_role_id,s.compute_resource
			FROM control.integration_installations s JOIN control.teams t ON t.id=s.team_id
			WHERE s.id=$1 AND t.deleted_at IS NULL AND s.approve_before>now()
			AND NOT EXISTS(SELECT 1 FROM control.integrations i WHERE i.installation_id=s.id)
			AND (s.requested_integration_id IS NULL OR EXISTS(SELECT 1 FROM control.integrations i
				WHERE i.id=s.requested_integration_id AND i.name=s.requested_name
				AND i.removed_at IS NULL AND i.installation_id IS NULL))`, reference).
			Scan(&p.Provider, &p.Compute, &p.AccountID, &p.Region, &p.ResourceID, &p.RuntimeIdentity, &p.RuntimeRoleID, &p.ComputeResource)
		p.Pending = err == nil
	}
	return p, publisherLookupError(err, ErrPublisherIdentity)
}

// a task can start before its first environment exists. subsequent attestations
// renew the same process and reconcile its current assignments. a different key
// cannot take over the task, and an expired process cannot resume its lease.
func (d *Database) RegisterIntegrationPublisher(ctx context.Context, proof VerifiedPublisher, now time.Time) (result IntegrationPublisher, retErr error) {
	clock := newAuthorizationClock(now)
	// compare repeat attestations at the precision stored by PostgreSQL.
	proof.VerifiedAt = proof.VerifiedAt.Truncate(time.Microsecond)
	proof.ExpiresAt = proof.ExpiresAt.Truncate(time.Microsecond)
	if _, err := publisherproof.NewPublicKey(proof.PublicKey); err != nil ||
		!opaqueid.Valid(proof.IntegrationID, opaqueid.IntegrationPrefix) ||
		proof.ComputeID == "" || len(proof.ComputeID) > 512 || proof.VerifiedAt.After(now) ||
		!proof.ExpiresAt.After(now) || proof.ExpiresAt.Sub(proof.VerifiedAt) > 2*time.Minute ||
		(proof.Compute == "microvm") != (proof.ActivationID != "") {
		return result, ErrPublisherIdentity
	}
	var selection controlv1.IntegrationAppSelection
	if proof.App != nil {
		selection = *proof.App
		if proof.Compute != "host" || !naming.ValidAuthorityLabel(selection.Team) || !naming.ValidProjectKey(selection.Project) ||
			!naming.ValidServiceName(selection.Environment) || selection.Environment == "local" {
			return result, ErrPublisherIdentity
		}
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "register integration publisher", &retErr)()
	var team, issuer, teamName string
	err = tx.QueryRow(ctx, `SELECT i.team_id,i.approved_by,t.display_name FROM control.integrations i
		JOIN control.integration_installations p ON p.id=i.installation_id
		JOIN control.teams t ON t.id=i.team_id AND t.deleted_at IS NULL
		WHERE i.id=$1 AND i.removed_at IS NULL AND p.resource_id=$2 AND p.runtime_identity=$3
		AND i.compute=$4 FOR SHARE OF t,i`, proof.IntegrationID, proof.ResourceID, proof.RuntimeIdentity, proof.Compute).Scan(&team, &issuer, &teamName)
	if err != nil {
		return result, publisherLookupError(err, ErrPublisherIdentity)
	}
	// take assignment before activation, as in cold selection. never acquire
	// service or run locks after the process identity or credential locks.
	// resolve the signed names only on the first registration. on retries
	// and renewals, a different assignment with those names is never eligible.
	rows, err := tx.Query(ctx, `SELECT a.id,a.environment_id,a.project_key,e.name FROM control.integration_assignments a
		JOIN control.deployments e ON e.id=a.environment_id AND e.deleted_at IS NULL
		LEFT JOIN control.integration_publishers prior ON prior.integration_id=a.integration_id AND prior.compute_id=$3
		WHERE a.integration_id=$1 AND a.revoked_at IS NULL AND ($2='' OR EXISTS(
			SELECT 1 FROM control.microvm_activations v WHERE v.id=$2 AND v.assignment_id=a.id))
		AND ($4='' OR CASE WHEN prior.publisher_identity_id IS NULL
			THEN $4=$5::text AND a.project_key=$6 AND e.name=$7
			ELSE a.id=prior.app_assignment_id END)
		ORDER BY a.project_key,e.name FOR SHARE OF a`, proof.IntegrationID, proof.ActivationID, proof.ComputeID,
		selection.Team, teamName, selection.Project, selection.Environment)
	if err != nil {
		return result, err
	}
	assignments, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (PublisherAssignment, error) {
		var a PublisherAssignment
		err := row.Scan(&a.ID, &a.EnvironmentID, &a.Project, &a.Name)
		return a, err
	})
	if err != nil {
		return result, err
	}
	var appAssignment string
	if proof.App != nil {
		if len(assignments) != 1 {
			return result, ErrPublisherIdentity
		}
		appAssignment = assignments[0].ID
	}
	if proof.ActivationID != "" {
		if len(assignments) != 1 {
			return result, ErrPublisherIdentity
		}
		var hardLimit time.Time
		err = tx.QueryRow(ctx, `SELECT launch_before+interval '8 hours' FROM control.microvm_activations
			WHERE id=$1 AND assignment_id=$2 AND microvm_id=$3 AND terminated_at IS NULL
			AND draining_at IS NULL FOR SHARE`, proof.ActivationID, assignments[0].ID, proof.ComputeID).Scan(&hardLimit)
		if err != nil {
			return result, publisherLookupError(err, ErrPublisherIdentity)
		}
		proof.ExpiresAt = minTime(proof.ExpiresAt, hardLimit)
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('tnl:integration-publisher:' || $1::text,0))`,
		proof.IntegrationID+"/"+proof.ComputeID); err != nil {
		return result, err
	}
	assignments, err = d.limitPublisherAssignments(ctx, tx, team, proof, assignments, clock)
	if err != nil {
		return result, err
	}
	q := controlstatedb.New(tx)
	deadline := minTime(proof.ExpiresAt, proof.VerifiedAt.Add(time.Minute))
	result, err = saveIntegrationPublisher(ctx, tx, q, proof, team, issuer, appAssignment, clock, &deadline)
	if err != nil {
		return IntegrationPublisher{}, err
	}
	for idx := range assignments {
		a := &assignments[idx]
		var revoked bool
		err = tx.QueryRow(ctx, `SELECT g.id,g.revoked_at IS NOT NULL
			FROM control.integration_publisher_scopes s JOIN control.publisher_grants g ON g.id=s.grant_id
			WHERE s.publisher_identity_id=$1 AND s.assignment_id=$2 FOR UPDATE OF g`,
			result.ID, a.ID).Scan(&a.GrantID, &revoked)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			// the existing expiring deployment credential row is the service-run
			// foreign key. only the assignment grants authority to this publisher.
			grant, err := insertPublisherGrant(ctx, q, result.ID, issuer, deploymentCredentialScope{team}, &result.ExpiresAt, now)
			if err != nil {
				return IntegrationPublisher{}, err
			}
			a.GrantID = grant.ID
			_, err = tx.Exec(ctx, `INSERT INTO control.integration_publisher_scopes
				(publisher_identity_id,integration_id,assignment_id,grant_id) VALUES ($1,$2,$3,$4)`,
				result.ID, proof.IntegrationID, a.ID, a.GrantID)
			if err != nil {
				return IntegrationPublisher{}, err
			}
		case err != nil:
			return IntegrationPublisher{}, err
		case revoked:
			return IntegrationPublisher{}, ErrPublisherIdentity
		default:
			if _, err = tx.Exec(ctx, `UPDATE control.publisher_grants SET expires_at=$2
				WHERE id=$1 AND expires_at<$2`, a.GrantID, result.ExpiresAt); err != nil {
				return IntegrationPublisher{}, err
			}
		}
	}
	if !deadline.After(clock.current()) {
		return IntegrationPublisher{}, ErrPublisherIdentity
	}
	result.TeamID, result.Team, result.Assignments = team, teamName, assignments
	return result, tx.Commit(ctx)
}

func saveIntegrationPublisher(ctx context.Context, tx pgx.Tx, q *controlstatedb.Queries, proof VerifiedPublisher, team, issuer, appAssignment string, clock authorizationClock, deadline *time.Time) (p IntegrationPublisher, err error) {
	digest := sha256.Sum256(proof.PublicKey)
	var current bool
	var verified time.Time
	err = tx.QueryRow(ctx, `SELECT p.publisher_identity_id,p.key_id,p.display_id,p.verified_at,p.lease_expires_at,
		p.key_digest=$3 AND p.activation_id IS NOT DISTINCT FROM $4 AND p.app_assignment_id IS NOT DISTINCT FROM $5
		AND i.revoked_at IS NULL AND k.retired_at IS NULL
		FROM control.integration_publishers p JOIN control.publisher_identities i ON i.id=p.publisher_identity_id
		JOIN control.publisher_identity_keys k ON k.id=p.key_id
		WHERE p.integration_id=$1 AND p.compute_id=$2 FOR SHARE OF i,k`,
		proof.IntegrationID, proof.ComputeID, digest[:], nullableText(proof.ActivationID), nullableText(appAssignment)).
		Scan(&p.ID, &p.KeyID, &p.DisplayID, &verified, &p.ExpiresAt, &current)
	if err == nil {
		// waiting for a grant must not revive a process which expired during
		// renewal. the original lease must still be valid at commit.
		*deadline = minTime(*deadline, p.ExpiresAt)
		if !current || !deadline.After(clock.current()) || proof.VerifiedAt.Before(verified) || proof.ExpiresAt.Before(p.ExpiresAt) {
			return p, ErrPublisherIdentity
		}
		if !proof.VerifiedAt.After(verified) {
			if !p.ExpiresAt.Equal(proof.ExpiresAt) {
				return p, ErrPublisherIdentity
			}
			return p, nil
		}
		p.ExpiresAt = proof.ExpiresAt
		_, err = tx.Exec(ctx, `UPDATE control.integration_publishers SET verified_at=$2,lease_expires_at=$3
			WHERE publisher_identity_id=$1`, p.ID, proof.VerifiedAt, p.ExpiresAt)
		return p, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return p, err
	}
	reused, err := q.PublisherPublicKeyExists(ctx, proof.PublicKey)
	if err != nil {
		return p, err
	}
	if reused || !proof.ExpiresAt.After(clock.current()) {
		return p, ErrPublisherIdentity
	}
	p.ID, err = opaqueid.New(opaqueid.PublisherIdentityPrefix)
	if err != nil {
		return p, err
	}
	p.KeyID, err = opaqueid.New(opaqueid.PublisherIdentityKeyPrefix)
	if err != nil {
		return p, err
	}
	label, err := naming.RandomHostnameLabel()
	if err != nil {
		return p, err
	}
	p.DisplayID = "p-" + label[:12]
	p.ExpiresAt = proof.ExpiresAt
	_, err = q.InsertPublisherIdentity(ctx, controlstatedb.InsertPublisherIdentityParams{ID: p.ID, TeamID: text(team),
		Name: p.DisplayID, Kind: "run", Ownership: "team", CreatedByIdentityID: text(issuer), CreatedAt: timestamptz(clock.entered)})
	if err != nil {
		return p, err
	}
	if err = q.InsertPublisherKey(ctx, controlstatedb.InsertPublisherKeyParams{ID: p.KeyID, PublisherIdentityID: p.ID,
		PublicKey: proof.PublicKey, Revision: 1, CreatedAt: timestamptz(clock.entered)}); err != nil {
		return p, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO control.integration_publishers
		(publisher_identity_id,key_id,key_digest,display_id,integration_id,team_id,compute_id,activation_id,verified_at,lease_expires_at,app_assignment_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, p.ID, p.KeyID, digest[:], p.DisplayID, proof.IntegrationID, team,
		proof.ComputeID, nullableText(proof.ActivationID), proof.VerifiedAt, p.ExpiresAt, nullableText(appAssignment))
	if errors.Is(projectConstraintError(err), ErrServiceConflict) {
		return p, ErrPublisherIdentity
	}
	return p, err
}

type AssignedEnvironment struct {
	AssignmentID  string                                 `json:"assignment_id"`
	EnvironmentID string                                 `json:"environment_id"`
	Project       string                                 `json:"project"`
	Name          string                                 `json:"name"`
	Revision      int64                                  `json:"revision,string"`
	Services      []DeploymentPublisherServiceAssignment `json:"services"`
}

// the access token selects one immutable assignment. an ECS task can read
// each of its environments independently. a VM only reconciles services
// requested during this activation, including later arrivals on the same VM.
func (d *Database) AssignedEnvironment(ctx context.Context, token string, now time.Time) (result AssignedEnvironment, retErr error) {
	clock := newAuthorizationClock(now)
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "read assigned environment", &retErr)()
	q := controlstatedb.New(tx)
	p, err := d.authenticatePublisherAccess(ctx, q, token, "", clock.current(), false)
	if err != nil {
		return result, err
	}
	// lock the environment before the assignment, in the same order as
	// push. lookup never relies on a mutable project or integration name.
	err = tx.QueryRow(ctx, `SELECT a.id,a.environment_id
		FROM control.integration_publisher_scopes s
		JOIN control.integration_publishers p USING(publisher_identity_id)
		JOIN control.integration_assignments a ON a.id=s.assignment_id
		JOIN control.deployments e ON e.id=a.environment_id AND e.deleted_at IS NULL
		WHERE s.grant_id=$1 AND p.publisher_identity_id=$2 AND p.key_id=$3 AND a.revoked_at IS NULL
		FOR SHARE OF e`, p.GrantID, p.ID, p.KeyID).Scan(&result.AssignmentID, &result.EnvironmentID)
	if err != nil {
		return AssignedEnvironment{}, publisherLookupError(err, ErrPublisherIdentity)
	}
	env, err := q.ObserveDeploymentByID(ctx, result.EnvironmentID)
	if err != nil {
		return AssignedEnvironment{}, publisherLookupError(err, ErrPublisherIdentity)
	}
	config, err := d.openDeploymentConfiguration(env)
	if err != nil {
		return AssignedEnvironment{}, err
	}
	result.Project, result.Name, result.Revision = env.ProjectKey, env.Name, env.Revision
	rows, err := tx.Query(ctx, `SELECT b.service,b.service_id,s.trust_revision
		FROM control.applied_project_services b JOIN control.services s ON s.id=b.service_id
		WHERE b.deployment_id=$1 AND EXISTS(SELECT 1 FROM control.publisher_service_permission($2,$3,s.id,$4))
		ORDER BY b.service`, env.ID, p.ID, p.GrantID, clock.current())
	if err != nil {
		return AssignedEnvironment{}, err
	}
	result.Services, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (DeploymentPublisherServiceAssignment, error) {
		var s DeploymentPublisherServiceAssignment
		if err := row.Scan(&s.Service, &s.ServiceID, &s.TrustRevision); err != nil {
			return s, err
		}
		binding, ok := config.Services[s.Service]
		if !ok {
			return s, ErrProjectConfigurationInvalid
		}
		s.GrantID = p.GrantID
		s.PreferredRegions = slices.Clone(config.Settings.PreferredRegions)
		s.Configuration = appliedPublicationConfiguration(binding)
		return s, nil
	})
	if err != nil {
		return AssignedEnvironment{}, err
	}
	if _, err := d.authenticatePublisherAccess(ctx, q, token, "", clock.current(), true); err != nil {
		return AssignedEnvironment{}, err
	}
	return result, tx.Commit(ctx)
}
