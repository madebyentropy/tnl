package state

import (
	"bytes"
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

type ReplacePublisherSigningKeyRequest struct {
	TeamID, PublisherIdentityID, EditorID string
	ExpectedKeyID, KeyID, Audience, Proof string
	PublicKey                             publisherproof.PublicKey
	Now                                   time.Time
}

// ReplacePublisherSigningKey uses a current human owner's permission and proof
// of the replacement key. it never accepts an assertion from a classical key.
// identities, grants, deployment membership and saved services are unchanged.
func (d *Database) ReplacePublisherSigningKey(ctx context.Context, r ReplacePublisherSigningKeyRequest) error {
	if !opaqueid.Valid(r.PublisherIdentityID, opaqueid.PublisherIdentityPrefix) ||
		!opaqueid.Valid(r.ExpectedKeyID, opaqueid.PublisherIdentityKeyPrefix) ||
		!opaqueid.Valid(r.KeyID, opaqueid.PublisherIdentityKeyPrefix) || r.KeyID == r.ExpectedKeyID {
		return ErrPublisherIdentity
	}
	proof, err := r.PublicKey.Verify(r.Proof, r.PublisherIdentityID, r.KeyID, r.ExpectedKeyID, r.Audience, r.Now)
	if err != nil {
		return ErrPublisherIdentity
	}
	clock := newAuthorizationClock(r.Now)
	return retryCredentialFence(ctx, func() (result error) {
		tx, err := d.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer rollback(ctx, tx, "replace publisher signing key", &result)()
		q := controlstatedb.New(tx)
		if _, err := q.LockLocalTeamForSession(ctx, r.TeamID); err != nil {
			return publisherLookupError(err, ErrPublisherIdentity)
		}
		parents, err := lockPublisherKeyParents(ctx, tx, r.TeamID, r.PublisherIdentityID, true)
		if err != nil {
			return err
		}
		if err := authorizePublisherManagement(ctx, q, r.TeamID, r.PublisherIdentityID, r.EditorID); err != nil {
			return err
		}
		var sessionUntil time.Time
		if principal, authenticated := ctx.Value(controlPrincipalKey{}).(ControlPrincipal); authenticated {
			if principal.IdentityID != r.EditorID {
				return ErrPublisherIdentity
			}
			// session authority precedes final publication counters. hold the
			// session through commit, then recheck its original expiry after waits.
			sessionUntil, err = currentVisitorParentSession(ctx, tx, principal, clock.current())
			if err != nil {
				if err == ErrVisitorPermission {
					return ErrPublisherIdentity
				}
				return err
			}
		}
		identity, err := q.ReadPublisherIdentity(ctx, r.PublisherIdentityID)
		if err != nil {
			return publisherLookupError(err, ErrPublisherIdentity)
		}
		if identity.RevokedAt.Valid {
			return ErrPublisherIdentity
		}
		if current, err := lockPublisherKeyParents(ctx, tx, r.TeamID, r.PublisherIdentityID, false); err != nil {
			return err
		} else if current != parents {
			return errCredentialFenceChanged
		}
		old, err := q.GetPublisherKey(ctx, controlstatedb.GetPublisherKeyParams{ID: r.ExpectedKeyID, PublisherIdentityID: r.PublisherIdentityID})
		if err != nil {
			return publisherLookupError(err, ErrPublisherIdentity)
		}
		next, err := q.GetPublisherKey(ctx, controlstatedb.GetPublisherKeyParams{ID: r.KeyID, PublisherIdentityID: r.PublisherIdentityID})
		if err == nil {
			// the key row is the durable receipt for a lost response. a later
			// replacement or revocation can never be undone by retrying it.
			if !old.RetiredAt.Valid || next.RetiredAt.Valid || next.SigningAlgorithm != publisherproof.Algorithm ||
				next.Revision != old.Revision+1 || !bytes.Equal(next.PublicKey, r.PublicKey) {
				return ErrPublisherIdentity
			}
		} else {
			if err != pgx.ErrNoRows {
				return err
			}
			if old.RetiredAt.Valid {
				return ErrPublisherIdentity
			}
			exists, err := q.PublisherPublicKeyExists(ctx, r.PublicKey)
			if err != nil {
				return err
			}
			if exists {
				return ErrPublisherIdentity
			}
			if n, err := q.RetirePublisherKey(ctx, controlstatedb.RetirePublisherKeyParams{ID: old.ID, Now: timestamptz(r.Now)}); err != nil {
				return err
			} else if n != 1 {
				return ErrPublisherIdentity
			}
			if err := q.InsertPublisherKey(ctx, controlstatedb.InsertPublisherKeyParams{ID: r.KeyID, PublisherIdentityID: identity.ID, PublicKey: r.PublicKey, Revision: old.Revision + 1, CreatedAt: timestamptz(r.Now)}); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE control.deployment_publisher_members SET key_id=$3
				WHERE publisher_identity_id=$1 AND key_id=$2`, identity.ID, old.ID, r.KeyID); err != nil {
				return err
			}
		}
		if err := q.FlushChangePublications(ctx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SET CONSTRAINTS ALL IMMEDIATE"); err != nil {
			return err
		}
		if err := authorizePublisherManagement(ctx, q, r.TeamID, identity.ID, r.EditorID); err != nil {
			return err
		}
		if !proof.Until.After(clock.current()) || !sessionUntil.IsZero() && !sessionUntil.After(clock.current()) {
			return ErrPublisherIdentity
		}
		return tx.Commit(ctx)
	})
}
