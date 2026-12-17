package state

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

var (
	ErrIntegrationPending = errors.New("integration is waiting for infrastructure approval")
	ErrIntegrationInUse   = errors.New("integration is assigned to an environment")
	integrationAccount    = regexp.MustCompile(`^[0-9]{12}$`)
	integrationRegion     = regexp.MustCompile(config.AWSRegionPattern)
)

type IntegrationSpec struct {
	Name, Provider, Compute, AccountID, Region string
}

func (s IntegrationSpec) valid() bool {
	if !naming.ValidServiceName(s.Name) {
		return false
	}
	switch s.Provider {
	case "host":
		return s.Compute == "host" && s.AccountID == "" && s.Region == ""
	case "aws":
		return s.Compute == "ecs" && integrationAccount.MatchString(s.AccountID) &&
			len(s.Region) <= 32 && integrationRegion.MatchString(s.Region)
	}
	return false
}

type Integration struct {
	IntegrationSpec
	ID, TeamID, ResourceID string
	Paired, CanUse         bool
}

// the provider verifier supplies these facts after proving control of the
// resource. never decode this type from the setup page or the team API.
type VerifiedInstallation struct {
	IntegrationSpec
	TeamID, RequestedIntegrationID           string
	ResourceID, RuntimeIdentity, LauncherARN string
	RuntimeRoleID, ComputeResource           string
	OnDemand                                 bool
	VerifiedAt, ApproveBefore                time.Time
}

// a setup reference identifies one installation. its launcher identity is
// immutable, but the infrastructure owner can enable or disable startup.
func (d *Database) RecordVerifiedInstallation(ctx context.Context, proof VerifiedInstallation, now time.Time) (_ string, retErr error) {
	if !proof.valid() || proof.ResourceID == "" || proof.RuntimeIdentity == "" ||
		proof.Compute != "ecs" && proof.LauncherARN != "" || proof.OnDemand && proof.LauncherARN == "" ||
		proof.VerifiedAt.After(now) || !proof.ApproveBefore.After(now) ||
		proof.ApproveBefore.Sub(proof.VerifiedAt) > 24*time.Hour {
		return "", ErrServiceAccess
	}
	clock := newAuthorizationClock(now)
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer rollback(ctx, tx, "record installation", &retErr)()
	if err := lockInstallation(ctx, tx, proof.ResourceID); err != nil {
		return "", err
	}
	reference, err := recordInstallation(ctx, tx, proof)
	if err != nil {
		return "", err
	}
	if !proof.ApproveBefore.After(clock.current()) {
		return "", ErrServiceAccess
	}
	return reference, tx.Commit(ctx)
}

// serialize approval with reports for the same resource. either the newer
// report supersedes the browser's selection, or it updates the approved
// installation. it must not leave a second pending reference after approval.
func lockInstallation(ctx context.Context, tx pgx.Tx, resource string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('tnl:installation:' || $1::text,0))`, resource)
	return err
}

func recordInstallation(ctx context.Context, tx pgx.Tx, proof VerifiedInstallation) (string, error) {
	// an approved stack update or a repeat host setup must keep the exact
	// reference used for registration. a changed role or resource needs review.
	var paired string
	err := tx.QueryRow(ctx, `SELECT p.id FROM control.integrations i
		JOIN control.integration_installations p ON p.id=i.installation_id
		WHERE i.resource_id=$1 AND i.removed_at IS NULL AND p.team_id=$2
		AND p.requested_name=$3 AND p.requested_integration_id IS NOT DISTINCT FROM NULLIF($4,'')
		AND p.provider=$5 AND p.compute=$6 AND p.account_id=$7 AND p.region=$8
		AND p.runtime_identity=$9 AND p.runtime_role_id=$10 AND p.compute_resource=$11 AND p.launcher_arn=$12`,
		proof.ResourceID, proof.TeamID, proof.Name, proof.RequestedIntegrationID, proof.Provider,
		proof.Compute, proof.AccountID, proof.Region, proof.RuntimeIdentity, proof.RuntimeRoleID,
		proof.ComputeResource, proof.LauncherARN).Scan(&paired)
	if err == nil && proof.LauncherARN != "" {
		// the signed observation time orders reports even when requests race.
		// an older retry cannot undo a newer mode or extend approval.
		tag, err := tx.Exec(ctx, `UPDATE control.integration_installations
			SET launcher_enabled=$2,launcher_observed_at=$3
			WHERE id=$1 AND (COALESCE(launcher_observed_at,verified_at)<$3 OR
				(COALESCE(launcher_observed_at,verified_at)=$3 AND launcher_enabled=$2))`,
			paired, proof.OnDemand, proof.VerifiedAt)
		if err == nil && tag.RowsAffected() != 1 {
			return "", ErrServiceAccess
		}
		return paired, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return paired, err
	}
	id, err := opaqueid.New(opaqueid.IntegrationSetupPrefix)
	if err != nil {
		return "", err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO control.integration_installations
		(id,team_id,requested_name,requested_integration_id,provider,compute,account_id,region,
		 resource_id,runtime_identity,launcher_arn,verified_at,approve_before,runtime_role_id,compute_resource,launcher_enabled)
		SELECT $1,$2,$3,NULLIF($4,''),$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16
		FROM control.teams t WHERE t.id=$2 AND t.deleted_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM control.integrations i WHERE i.resource_id=$9 AND i.removed_at IS NULL)
		AND ($4='' OR EXISTS (SELECT 1 FROM control.integrations i WHERE i.id=$4 AND i.team_id=t.id
		 AND i.name=$3 AND i.provider=$5 AND i.compute=$6 AND i.account_id=$7 AND i.region=$8
		 AND i.removed_at IS NULL AND i.installation_id IS NULL))
		ON CONFLICT (resource_id,verified_at) DO NOTHING`,
		id, proof.TeamID, proof.Name, proof.RequestedIntegrationID, proof.Provider, proof.Compute, proof.AccountID,
		proof.Region, proof.ResourceID, proof.RuntimeIdentity, proof.LauncherARN, proof.VerifiedAt, proof.ApproveBefore, proof.RuntimeRoleID, proof.ComputeResource, proof.OnDemand)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		// retries of the same signed observation cannot create more pending
		// installations or extend the original approval deadline.
		err := tx.QueryRow(ctx, `SELECT id FROM control.integration_installations
			WHERE resource_id=$1 AND verified_at=$2 AND team_id=$3 AND requested_name=$4
			AND requested_integration_id IS NOT DISTINCT FROM NULLIF($5,'')
			AND provider=$6 AND compute=$7 AND account_id=$8 AND region=$9
			AND runtime_identity=$10 AND launcher_arn=$11 AND approve_before=$12
			AND runtime_role_id=$13 AND compute_resource=$14 AND launcher_enabled=$15`, proof.ResourceID, proof.VerifiedAt, proof.TeamID,
			proof.Name, proof.RequestedIntegrationID, proof.Provider, proof.Compute, proof.AccountID, proof.Region,
			proof.RuntimeIdentity, proof.LauncherARN, proof.ApproveBefore, proof.RuntimeRoleID, proof.ComputeResource, proof.OnDemand).Scan(&id)
		if err != nil {
			return "", publisherLookupError(err, ErrServiceAccess)
		}
	}
	return id, nil
}

type integrationEdit struct {
	tx            pgx.Tx
	member        serviceMembership
	actor         string
	clock         authorizationClock
	approveBefore *time.Time
}

func (d *Database) editIntegration(ctx context.Context, team, actor string, now time.Time, edit func(*integrationEdit) error) (retErr error) {
	clock := newAuthorizationClock(now)
	tx, err := d.beginServiceAccess(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer rollback(ctx, tx, "edit integration", &retErr)()
	if _, err = controlstatedb.New(tx).LockLocalTeamForSession(ctx, team); err != nil {
		return publisherLookupError(err, ErrServiceAccess)
	}
	member, err := serviceMembershipUnderTeamGuard(ctx, tx, team, actor, clock)
	if err != nil {
		return err
	}
	if err = member.requireAdministrator(ctx); err != nil {
		return err
	}
	e := &integrationEdit{tx: tx, member: member, actor: actor, clock: clock}
	if err = edit(e); err != nil {
		return projectConstraintError(err)
	}
	return finishServiceCreation(ctx, tx, team, actor, member, e.approveBefore, clock)
}

func (e *integrationEdit) create(ctx context.Context, spec IntegrationSpec) (Integration, error) {
	if !spec.valid() {
		return Integration{}, ErrProjectConfigurationInvalid
	}
	id, err := opaqueid.New(opaqueid.IntegrationPrefix)
	if err != nil {
		return Integration{}, err
	}
	_, err = e.tx.Exec(ctx, `INSERT INTO control.integrations
	    (id,team_id,name,provider,compute,account_id,region,created_by,created_at)
	    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, e.member.teamID, spec.Name, spec.Provider, spec.Compute,
		spec.AccountID, spec.Region, e.actor, e.clock.current())
	return Integration{ID: id, TeamID: e.member.teamID, IntegrationSpec: spec}, err
}

func (d *Database) CreateIntegration(ctx context.Context, team, actor string, spec IntegrationSpec, now time.Time) (result Integration, err error) {
	err = d.editIntegration(ctx, team, actor, now, func(e *integrationEdit) error {
		var createErr error
		result, createErr = e.create(ctx, spec)
		return createErr
	})
	return result, err
}

func (e *integrationEdit) installation(ctx context.Context, reference string) (VerifiedInstallation, error) {
	var p VerifiedInstallation
	err := e.tx.QueryRow(ctx, `SELECT team_id,requested_name,COALESCE(requested_integration_id,''),provider,
		compute,account_id,region,resource_id,runtime_identity,launcher_arn,verified_at,approve_before,runtime_role_id,compute_resource,launcher_enabled
		FROM control.integration_installations p WHERE id=$1 AND team_id=$2
		AND NOT EXISTS(SELECT 1 FROM control.integrations i WHERE i.installation_id=p.id)
		AND (provider<>'aws' OR NOT EXISTS(SELECT 1 FROM control.integration_installations newer
			WHERE newer.resource_id=p.resource_id AND newer.verified_at>p.verified_at))
		AND (requested_integration_id IS NULL OR EXISTS(SELECT 1 FROM control.integrations i
			WHERE i.id=p.requested_integration_id AND i.name=p.requested_name
			AND i.removed_at IS NULL AND i.installation_id IS NULL))`, reference, e.member.teamID).
		Scan(&p.TeamID, &p.Name, &p.RequestedIntegrationID, &p.Provider, &p.Compute, &p.AccountID, &p.Region,
			&p.ResourceID, &p.RuntimeIdentity, &p.LauncherARN, &p.VerifiedAt, &p.ApproveBefore, &p.RuntimeRoleID, &p.ComputeResource, &p.OnDemand)
	if err != nil {
		return VerifiedInstallation{}, publisherLookupError(err, ErrServiceAccess)
	}
	if !p.ApproveBefore.After(e.clock.current()) {
		return VerifiedInstallation{}, ErrServiceAccess
	}
	e.approveBefore = &p.ApproveBefore
	return p, nil
}

func (d *Database) GetIntegrationSetup(ctx context.Context, team, actor, reference string, now time.Time) (result VerifiedInstallation, err error) {
	err = d.editIntegration(ctx, team, actor, now, func(e *integrationEdit) error {
		var readErr error
		result, readErr = e.installation(ctx, reference)
		return readErr
	})
	return result, err
}

// an infrastructure-first approval creates its own integration. it cannot
// silently take over a pending registration with a matching name.
func (d *Database) ApproveIntegration(ctx context.Context, team, actor, reference string, now time.Time) (result Integration, err error) {
	err = d.editIntegration(ctx, team, actor, now, func(e *integrationEdit) error {
		var resource string
		if err := e.tx.QueryRow(ctx, `SELECT resource_id FROM control.integration_installations WHERE id=$1 AND team_id=$2`, reference, team).Scan(&resource); err != nil {
			return publisherLookupError(err, ErrServiceAccess)
		}
		if err := lockInstallation(ctx, e.tx, resource); err != nil {
			return err
		}
		p, err := e.installation(ctx, reference)
		if err != nil {
			return err
		}
		result = Integration{TeamID: team, ID: p.RequestedIntegrationID, IntegrationSpec: p.IntegrationSpec}
		if result.ID == "" {
			result, err = e.create(ctx, result.IntegrationSpec)
			if err != nil {
				return err
			}
		}
		tag, err := e.tx.Exec(ctx, `UPDATE control.integrations SET installation_id=$3,
			resource_id=$4,approved_by=$5,approved_at=$6 WHERE id=$1 AND team_id=$2 AND name=$7
			AND installation_id IS NULL AND removed_at IS NULL`,
			result.ID, team, reference, p.ResourceID, actor, e.clock.current(), result.Name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrServiceAccess
		}
		// grant the approver use explicitly. future project edits always check
		// current membership and use permission, even for administrators.
		if err := e.setUse(ctx, result.ID, e.member.id, true); err != nil {
			return err
		}
		result.Paired, result.CanUse = true, true
		if p.Provider == "aws" {
			result.ResourceID = p.ResourceID
		}
		return nil
	})
	return result, err
}

func (e *integrationEdit) setUse(ctx context.Context, id, membership string, allow bool) error {
	if !allow {
		_, err := e.tx.Exec(ctx, `UPDATE control.integration_users SET revoked_at=$4
			WHERE integration_id=$1 AND membership_id=$2 AND team_id=$3 AND revoked_at IS NULL`,
			id, membership, e.member.teamID, e.clock.current())
		return err
	}
	tag, err := e.tx.Exec(ctx, `INSERT INTO control.integration_users(team_id,integration_id,membership_id,granted_by,granted_at)
		SELECT $1,$2,$3,$4,$5 FROM control.team_memberships m
		WHERE m.id=$3 AND m.team_id=$1 AND control.active_membership(m.id,$5)
		ON CONFLICT (integration_id,membership_id) DO UPDATE SET
		granted_by=excluded.granted_by,granted_at=excluded.granted_at,revoked_at=NULL`,
		e.member.teamID, id, membership, e.actor, e.clock.current())
	if err == nil && tag.RowsAffected() != 1 {
		return ErrServiceAccess
	}
	return err
}

func (d *Database) SetIntegrationUse(ctx context.Context, team, actor, id, membership string, allow bool, now time.Time) error {
	return d.editIntegration(ctx, team, actor, now, func(e *integrationEdit) error {
		var locked string
		if err := e.tx.QueryRow(ctx, `SELECT id FROM control.integrations WHERE id=$1 AND team_id=$2
			AND removed_at IS NULL AND installation_id IS NOT NULL FOR UPDATE`, id, team).Scan(&locked); err != nil {
			return publisherLookupError(err, ErrServiceAccess)
		}
		return e.setUse(ctx, id, membership, allow)
	})
}

func (d *Database) RenameIntegration(ctx context.Context, team, actor, id, name string, now time.Time) error {
	if !naming.ValidServiceName(name) {
		return ErrProjectConfigurationInvalid
	}
	return d.editIntegration(ctx, team, actor, now, func(e *integrationEdit) error {
		var saved string
		err := e.tx.QueryRow(ctx, `UPDATE control.integrations SET name=$3 WHERE id=$1 AND team_id=$2
			AND removed_at IS NULL RETURNING id`, id, team, name).Scan(&saved)
		return publisherLookupError(err, ErrServiceAccess)
	})
}

func (d *Database) RemoveIntegration(ctx context.Context, team, actor, id string, now time.Time) error {
	return d.editIntegration(ctx, team, actor, now, func(e *integrationEdit) error {
		var saved string
		err := e.tx.QueryRow(ctx, `UPDATE control.integrations SET removed_at=$3 WHERE id=$1
			AND team_id=$2 AND removed_at IS NULL RETURNING id`, id, team, e.clock.current()).Scan(&saved)
		if err != nil {
			return publisherLookupError(err, ErrServiceAccess)
		}
		// a push takes a shared integration lock. use a fresh snapshot after
		// waiting for it so a concurrently committed assignment is visible.
		var used bool
		err = e.tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM control.integration_assignments
			WHERE integration_id=$1 AND revoked_at IS NULL)`, id).Scan(&used)
		if err == nil && used {
			return ErrIntegrationInUse
		}
		return err
	})
}

type IntegrationPage struct {
	Integrations []Integration
	NextCursor   string
}

func (d *Database) ListIntegrations(ctx context.Context, team, actor, cursor string, now time.Time) (result IntegrationPage, retErr error) {
	after, err := decodeDiscoveryCursor(cursor, "integrations/v1", team, actor)
	if err != nil {
		return result, err
	}
	clock := newAuthorizationClock(now)
	tx, err := d.beginServiceAccess(ctx, pgx.TxOptions{})
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "list integrations", &retErr)()
	if _, err = controlstatedb.New(tx).LockLocalTeamForSession(ctx, team); err != nil {
		return result, publisherLookupError(err, ErrServiceAccess)
	}
	member, err := serviceMembershipUnderTeamGuard(ctx, tx, team, actor, clock)
	if err != nil {
		return result, err
	}
	rows, err := tx.Query(ctx, `SELECT i.id,i.team_id,i.name,i.provider,i.compute,i.account_id,i.region,
		i.installation_id IS NOT NULL,u.membership_id IS NOT NULL,
		CASE WHEN i.provider='aws' THEN COALESCE(i.resource_id,'') ELSE '' END
		FROM control.integrations i LEFT JOIN control.integration_users u ON u.integration_id=i.id
		AND u.membership_id=$2 AND u.revoked_at IS NULL WHERE i.team_id=$1 AND i.removed_at IS NULL
		AND ($3 OR u.membership_id IS NOT NULL) AND i.name>$4 ORDER BY i.name LIMIT 101`,
		team, member.id, member.administrator(), after)
	if err != nil {
		return result, err
	}
	result.Integrations, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Integration, error) {
		var i Integration
		err := row.Scan(&i.ID, &i.TeamID, &i.Name, &i.Provider, &i.Compute, &i.AccountID, &i.Region, &i.Paired, &i.CanUse, &i.ResourceID)
		return i, err
	})
	if err != nil {
		return result, err
	}
	if len(result.Integrations) > 100 {
		result.NextCursor = encodeDiscoveryCursor(discoveryCursor{Kind: "integrations/v1", Team: team, Actor: actor, After: result.Integrations[99].Name})
		result.Integrations = result.Integrations[:100]
	}
	return result, finishServiceCreation(ctx, tx, team, actor, member, nil, clock)
}
