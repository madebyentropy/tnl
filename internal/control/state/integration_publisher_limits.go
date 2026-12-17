package state

import (
	"context"
	"errors"
	"maps"

	"github.com/jackc/pgx/v5"
)

var ErrProjectPublisherLimit = errors.New("project publisher limit reached")

// ConfigureProjectPublisherLimits is called before control starts serving.
// all control processes must use the same overrides.
func (d *Database) ConfigureProjectPublisherLimits(limits map[string]int) {
	d.projectPublisherLimits = maps.Clone(limits)
}

// assignments are locked in project order before the compute instance. take
// quota locks in that same order, before writing any process or grant rows.
// one process uses one place per project, however many environments it serves.
func (d *Database) limitPublisherAssignments(ctx context.Context, tx pgx.Tx, team string, proof VerifiedPublisher, assignments []PublisherAssignment, clock authorizationClock) ([]PublisherAssignment, error) {
	if len(d.projectPublisherLimits) == 0 {
		return assignments, nil
	}
	allowed := assignments[:0]
	for len(assignments) > 0 {
		project := assignments[0].Project
		n := 1
		for n < len(assignments) && assignments[n].Project == project {
			n++
		}
		if limit := d.projectPublisherLimits[team+"/"+project]; limit > 0 {
			ok, err := admitProjectPublisher(ctx, tx, team, limit, proof, assignments[:n], clock)
			if err != nil {
				return nil, err
			}
			if !ok {
				// a shared host or task can keep serving other projects and
				// pick this one up on a later renewal.
				if proof.App != nil || proof.ActivationID != "" {
					return nil, ErrProjectPublisherLimit
				}
				assignments = assignments[n:]
				continue
			}
		}
		allowed = append(allowed, assignments[:n]...)
		assignments = assignments[n:]
	}
	return allowed, nil
}

func admitProjectPublisher(ctx context.Context, tx pgx.Tx, team string, limit int, proof VerifiedPublisher, assignments []PublisherAssignment, clock authorizationClock) (bool, error) {
	ids := make([]string, len(assignments))
	for i, a := range assignments {
		ids[i] = a.ID
	}
	// the compute lock prevents a second registration for this process.
	// saveIntegrationPublisher checks its key and original lease after waits.
	var renewing bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM control.integration_publishers p
		JOIN control.integration_publisher_scopes s USING(publisher_identity_id)
		WHERE p.integration_id=$1 AND p.compute_id=$2 AND s.assignment_id=ANY($3))`,
		proof.IntegrationID, proof.ComputeID, ids).Scan(&renewing)
	if err != nil {
		return false, err
	}
	project := assignments[0].Project
	lock := "tnl:project-publishers:" + team + "/" + project
	if renewing {
		// renewals progress together. a new owner must see their committed
		// deadlines before reusing an apparently expired place.
		_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, lock)
		return err == nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, lock); err != nil {
		return false, err
	}
	var total int
	err = tx.QueryRow(ctx, `SELECT count(DISTINCT p.publisher_identity_id)
		FROM control.integration_assignments a
		JOIN control.integration_publisher_scopes s ON s.assignment_id=a.id
		JOIN control.integration_publishers p ON p.publisher_identity_id=s.publisher_identity_id
		JOIN control.publisher_identities i ON i.id=p.publisher_identity_id AND i.revoked_at IS NULL
		WHERE a.team_id=$1 AND a.project_key=$2 AND a.revoked_at IS NULL AND p.lease_expires_at>$3
		AND EXISTS(SELECT 1 FROM control.integration_publisher_environment(p.publisher_identity_id,s.grant_id,$3))`,
		team, project, clock.current()).Scan(&total)
	return total < limit, err
}
