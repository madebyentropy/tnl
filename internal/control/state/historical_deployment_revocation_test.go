package state

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

// historical publication parents precede both publisher fences. globally order the
// identities: two management publishers can revoke each other. the target gets
// exclusive authority; its manager is checked under shared authority and never
// needs a later lock on an independent publication parent.
func lockDeploymentRevocationPublishers(ctx context.Context, tx pgx.Tx, access deploymentAccess, target string) error {
	publishers := []string{target}
	if access.grantID != "" && access.principalID != target {
		if access.principalID < target {
			publishers = []string{access.principalID, target}
		} else {
			publishers = append(publishers, access.principalID)
		}
	}
	q := controlstatedb.New(tx)
	for _, publisher := range publishers {
		if publisher == target {
			row, err := q.LockPublisherIdentity(ctx, target)
			if err != nil {
				return publisherLookupError(err, ErrDeploymentPublisherNotFound)
			}
			if row.TeamID.String != access.scope.TeamID || row.GuestID.Valid {
				return ErrDeploymentPublisherNotFound
			}
		} else {
			var id string
			if err := tx.QueryRow(ctx, `SELECT id FROM control.publisher_identities WHERE id=$1 FOR SHARE`,
				publisher).Scan(&id); err != nil {
				return publisherLookupError(err, ErrPublisherIdentity)
			}
		}
	}
	if access.grantID != "" {
		// both identities are now fenced. the existing credential observer
		// also protects the exact manager grant before fresh authentication.
		return observeDeploymentCredential(ctx, tx, access.principalID, access.grantID)
	}
	return nil
}
