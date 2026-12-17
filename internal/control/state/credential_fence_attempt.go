package state

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/madebyentropy/tnl/internal/failure"
)

var errCredentialFenceChanged = errors.New("credential admission parents changed or are busy")

// retain the original request clock and context across bounded whole-transaction
// retries. a joined rollback failure is never mistaken for a retryable wait.
func retryCredentialFence(ctx context.Context, attempt func() error) error {
	for n := range 8 {
		err := attempt()
		if !failure.Only(err, errCredentialFenceChanged) || n == 7 {
			return err
		}
		timer := time.NewTimer(min(time.Duration(n+1)*5*time.Millisecond, 50*time.Millisecond))
		select {
		case <-ctx.Done():
			timer.Stop()
			return context.Cause(ctx)
		case <-timer.C:
		}
	}
	panic("unreachable credential fence attempt")
}

func credentialFenceWait(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "55P03" && failure.Only(err, pg) {
		return errCredentialFenceChanged
	}
	return err
}

// previous binaries read credentials under their service guard, without an exact
// credential row fence. protect their affected admission parents too. projects
// exclude newly bound services; identity/FK exclusion and a fresh fingerprint
// catch grants, allocations and runs committed while parent locks were acquired.
// exact-service parents also protect previous run preparation's current-key
// check. their already started runs retain retired-key recovery afterward.
func lockPublisherKeyParents(ctx context.Context, tx pgx.Tx, team, publisher string, lock bool) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	_, err := tx.Exec(ctx, `DECLARE publisher_key_parents NO SCROLL CURSOR FOR
	WITH approvals AS MATERIALIZED (
		SELECT approval.grant_id,approval.team_id,approval.project_key
		FROM control.deployment_management_grants approval
		JOIN control.publisher_grants grant_record ON grant_record.id=approval.grant_id
		WHERE grant_record.publisher_identity_id=$2 AND grant_record.revoked_at IS NULL
	), parents AS (
		SELECT allocation.service_id FROM control.publisher_namespace_allocations allocation
			WHERE allocation.publisher_identity_id=$2
		UNION SELECT grant_record.service_id FROM control.publisher_grants grant_record
			WHERE grant_record.publisher_identity_id=$2 AND grant_record.kind='service' AND grant_record.revoked_at IS NULL
		UNION SELECT run.service_id FROM control.service_runs run
			JOIN control.publisher_grants grant_record ON grant_record.id=run.publisher_grant_id
			WHERE run.publisher_identity_id=$2 AND grant_record.kind<>'service' AND run.closed_at IS NULL
		UNION SELECT binding.service_id FROM approvals approval
			JOIN control.deployment_management_services selection ON selection.grant_id=approval.grant_id
				AND selection.capability='connect' AND selection.revoked_at IS NULL
			JOIN control.applied_project_services binding ON binding.team_id=approval.team_id
				AND binding.project_key=approval.project_key AND binding.service=selection.service
	)
	SELECT kind,id FROM (
		SELECT DISTINCT 'project'::text AS kind,project_key AS id FROM approvals WHERE team_id=$1
		UNION ALL
		SELECT 'service'::text,id FROM control.services
			WHERE team_id=$1 AND deleted_at IS NULL AND id IN (SELECT service_id FROM parents)
	) ordered ORDER BY kind COLLATE "C",id COLLATE "C"`, team, publisher)
	if err != nil {
		return result, err
	}
	type parent struct{ kind, id string }
	fingerprint := sha256.New()
	// retain only one bounded page while the cursor keeps the initial snapshot.
	// deleted services cannot be reenabled or allocated again; their tombstones
	// need no admission guard and never enter this key-retirement inventory.
	for {
		rows, err := tx.Query(ctx, `FETCH FORWARD 256 FROM publisher_key_parents`)
		if err != nil {
			return result, err
		}
		parents, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (parent, error) {
			var p parent
			err := row.Scan(&p.kind, &p.id)
			return p, err
		})
		if err != nil {
			return result, err
		}
		for _, p := range parents {
			_, _ = fingerprint.Write([]byte(p.kind + "\x00" + p.id + "\x00"))
			if lock {
				var found string
				if p.kind == "project" {
					err = tx.QueryRow(ctx, `SELECT project_key FROM control.applied_projects WHERE team_id=$1 AND project_key=$2 FOR SHARE`, team, p.id).Scan(&found)
				} else {
					err = tx.QueryRow(ctx, `SELECT id FROM control.services WHERE id=$1 AND team_id=$2 FOR UPDATE`, p.id, team).Scan(&found)
				}
				if err != nil {
					return result, err
				}
			}
		}
		if len(parents) < 256 {
			break
		}
	}
	if _, err := tx.Exec(ctx, `CLOSE publisher_key_parents`); err != nil {
		return result, err
	}
	copy(result[:], fingerprint.Sum(nil))
	return result, nil
}

// issued workload rights only shrink. locking their service parents protects
// previous admissions too; take the session NOWAIT afterward because a previous
// issuer may still hold session -> service. retry rather than reverse that wait.
func lockWorkloadRevocationParents(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `SELECT service.id FROM control.services service
		JOIN control.workload_session_services rights ON rights.service_id=service.id
		WHERE rights.workload_session_id=$1 ORDER BY service.id COLLATE "C" FOR UPDATE OF service`, id)
	return err
}
