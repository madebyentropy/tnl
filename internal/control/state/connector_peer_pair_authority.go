package state

import (
	"bytes"
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// connectorPeerPairSubjectKey restores only the subject and exact parent saved by
// authenticated pair creation. relay and publisher contexts are not human proof.
// callers hold the service admission and pair locks through key delivery.
func connectorPeerPairSubjectKey(ctx context.Context, tx pgx.Tx, pair controlstatedb.ControlConnectorPeerPair, now time.Time) (VisitorSubject, []byte, time.Time, error) {
	if !connectorPeerPairUnretired(pair) {
		return VisitorSubject{}, nil, time.Time{}, ErrServiceAccess
	}
	subject := VisitorSubject{Kind: pair.SubjectKind}
	var parentUntil time.Time
	switch subject.Kind {
	case tunnelv1.VisitorHumanDevice:
		if !pair.ParentControlSessionID.Valid || pair.ParentControlSessionID.String == "" {
			return VisitorSubject{}, nil, time.Time{}, ErrServiceAccess
		}
		subject.DeviceID = pair.SubjectID
		if err := tx.QueryRow(ctx, `SELECT identity_id FROM control.visitor_devices WHERE id=$1 AND revoked_at IS NULL FOR SHARE`, pair.SubjectID).Scan(&subject.IdentityID); err != nil {
			return VisitorSubject{}, nil, time.Time{}, publisherLookupError(err, ErrServiceAccess)
		}
		parent, err := controlstatedb.New(tx).GetVisitorParentSession(ctx, pair.ParentControlSessionID.String)
		if err != nil {
			return VisitorSubject{}, nil, time.Time{}, publisherLookupError(err, ErrServiceAccess)
		}
		if parent.IdentityID != subject.IdentityID || parent.RevokedAt.Valid || !parent.AccessExpiresAt.Time.After(now) || !parent.RefreshExpiresAt.Time.After(now) {
			return VisitorSubject{}, nil, time.Time{}, ErrServiceAccess
		}
		parentUntil = minTime(parent.AccessExpiresAt.Time, parent.RefreshExpiresAt.Time)
		ctx = WithControlPrincipal(ctx, ControlPrincipal{IdentityID: subject.IdentityID, SessionID: parent.ID})
	case tunnelv1.VisitorWorkloadSession:
		subject.WorkloadSessionID = pair.SubjectID
	case tunnelv1.VisitorRegisteredKey:
		var ok bool
		subject.GrantID, subject.KeyID, ok = strings.Cut(pair.SubjectID, ".")
		if !ok || subject.Validate() != nil {
			return VisitorSubject{}, nil, time.Time{}, ErrServiceAccess
		}
	default:
		return VisitorSubject{}, nil, time.Time{}, ErrServiceAccess
	}
	key, until, err := AuthenticateVisitorSubjectKey(ctx, tx, subject, pair.ServiceID, now)
	if err != nil {
		return VisitorSubject{}, nil, time.Time{}, err
	}
	if !parentUntil.IsZero() {
		until = minTime(until, parentUntil)
	}
	if !until.After(now) || !subject.ValidSigningPublicKey(pair.OwnerPublicKey) || !bytes.Equal(key, pair.OwnerPublicKey) {
		return VisitorSubject{}, nil, time.Time{}, ErrServiceAccess
	}
	return subject, key, until, nil
}
