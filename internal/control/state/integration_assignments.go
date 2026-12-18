package state

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

// lock order: team, integration, project, services, assignment. changing use
// permission takes the exclusive integration lock. read the grant in a fresh
// statement after any wait so a concurrent revocation is always visible.
func integrationForPush(ctx context.Context, tx pgx.Tx, member serviceMembership, name string) (i Integration, err error) {
	if !naming.ValidServiceName(name) {
		return i, ErrProjectConfigurationInvalid
	}
	err = tx.QueryRow(ctx, `SELECT id,team_id,name,provider,compute,account_id,region,installation_id IS NOT NULL
		FROM control.integrations WHERE team_id=$1 AND name=$2 AND removed_at IS NULL FOR SHARE`,
		member.teamID, name).Scan(&i.ID, &i.TeamID, &i.Name, &i.Provider, &i.Compute, &i.AccountID, &i.Region, &i.Paired)
	if err != nil {
		return i, publisherLookupError(err, ErrServiceAccess)
	}
	if !i.Paired {
		return i, ErrIntegrationPending
	}
	err = requireIntegrationUse(ctx, tx, member, i.ID)
	i.CanUse = err == nil
	return i, err
}

// a target edit already holds the environment lock. lock only the use grant,
// never the integration parent after the project. revocation updates this row.
func requireIntegrationUse(ctx context.Context, tx pgx.Tx, member serviceMembership, integration string) error {
	var granted bool
	err := tx.QueryRow(ctx, `SELECT true FROM control.integration_users
		WHERE integration_id=$1 AND membership_id=$2 AND team_id=$3 AND revoked_at IS NULL FOR SHARE`,
		integration, member.id, member.teamID).Scan(&granted)
	return publisherLookupError(err, ErrServiceAccess)
}

// the project lock prevents an assignment change until commit. an unassigned
// record has no infrastructure to authorize.
func authorizeAssignedEdit(ctx context.Context, tx pgx.Tx, environment string, member serviceMembership) error {
	var integration string
	err := tx.QueryRow(ctx, `SELECT integration_id FROM control.integration_assignments
		WHERE environment_id=$1 AND revoked_at IS NULL`, environment).Scan(&integration)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// a management key cannot borrow the membership of its issuer.
	if member.id == "" {
		return ErrDeploymentAccess
	}
	return requireIntegrationUse(ctx, tx, member, integration)
}

// the project lock serializes changes to the environment, including creation.
// keep the assignment (and certificate scope) across ordinary service edits.
func assignIntegration(ctx context.Context, tx pgx.Tx, team, project, environment, integration string, now time.Time) (bool, error) {
	var previous string
	err := tx.QueryRow(ctx, `SELECT integration_id FROM control.integration_assignments
		WHERE environment_id=$1 AND revoked_at IS NULL FOR UPDATE`, environment).Scan(&previous)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if previous == integration {
		return false, nil
	}
	if previous != "" {
		if _, err := tx.Exec(ctx, `UPDATE control.integration_assignments SET revoked_at=$2
			WHERE environment_id=$1 AND revoked_at IS NULL`, environment, now); err != nil {
			return false, err
		}
	}
	id, err := opaqueid.New(opaqueid.IntegrationAssignmentPrefix)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO control.integration_assignments
		(id,integration_id,team_id,project_key,environment_id,assigned_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		id, integration, team, project, environment, now)
	return true, err
}
