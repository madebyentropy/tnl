package state

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/madebyentropy/tnl/internal/client/state/clientstatedb"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// PublisherIdentityMetadata contains no signing key. explicit replacement can
// inspect an old identity's binding without opening or authenticating its key.
type PublisherIdentityMetadata struct {
	ID, Algorithm                                    string
	PublicDocument                                   []byte
	PendingEnrollmentID, SelectionKind, SelectionKey string
}

func (s *Store) PublisherIdentityMetadata(ctx context.Context, id string) (PublisherIdentityMetadata, bool, error) {
	if !validOpaqueValue(id, 256) {
		return PublisherIdentityMetadata{}, false, ErrPublisherStateConflict
	}
	row, err := s.database.queries.GetPublisherIdentity(ctx, clientstatedb.GetPublisherIdentityParams{ServerOrigin: s.controlEndpoint, IdentityID: id})
	if errors.Is(err, sql.ErrNoRows) {
		pending, err := s.database.queries.GetPendingPublisherIdentityMetadata(ctx, clientstatedb.GetPendingPublisherIdentityMetadataParams{ServerOrigin: s.controlEndpoint, IdentityID: sql.NullString{String: id, Valid: true}})
		if errors.Is(err, sql.ErrNoRows) {
			return PublisherIdentityMetadata{}, false, nil
		}
		if err != nil {
			return PublisherIdentityMetadata{}, false, err
		}
		return PublisherIdentityMetadata{ID: id, Algorithm: pending.SigningAlgorithm, PublicDocument: []byte(pending.ResultJson.String),
			PendingEnrollmentID: pending.EnrollmentID, SelectionKind: pending.SelectionKind, SelectionKey: pending.SelectionKey}, true, nil
	}
	if err != nil {
		return PublisherIdentityMetadata{}, false, err
	}
	return PublisherIdentityMetadata{ID: row.IdentityID, Algorithm: row.SigningAlgorithm, PublicDocument: []byte(row.PublicDocumentJson)}, true, nil
}

// ReplacePublisherIdentitySigningKey commits the new document and sealed key
// together, preserving every selection. the owner first obtains control's exact
// replacement receipt; this storage operation grants no remote permission.
func (s *Store) ReplacePublisherIdentitySigningKey(ctx context.Context, expected PublisherIdentityMetadata, replacement PublisherIdentity) error {
	if expected.ID != replacement.ID || !validOpaqueValue(expected.ID, 256) ||
		(expected.Algorithm != "" && expected.Algorithm != "Ed25519" && expected.Algorithm != publisherproof.Algorithm) ||
		!json.Valid(replacement.PublicDocument) || len(replacement.PublicDocument) > 65536 ||
		len(replacement.SigningKey) != publisherproof.PrivateKeySize {
		return ErrPublisherStateConflict
	}
	tx, err := s.database.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := s.database.queries.WithTx(tx)
	row, err := q.GetPublisherIdentity(ctx, clientstatedb.GetPublisherIdentityParams{ServerOrigin: s.controlEndpoint, IdentityID: expected.ID})
	if errors.Is(err, sql.ErrNoRows) && expected.PendingEnrollmentID != "" {
		pending, err := q.GetPendingPublisherEnrollment(ctx, clientstatedb.GetPendingPublisherEnrollmentParams{ServerOrigin: s.controlEndpoint, EnrollmentID: expected.PendingEnrollmentID})
		if err != nil {
			return err
		}
		if pending.SigningAlgorithm != expected.Algorithm || pending.ResultJson.String != string(expected.PublicDocument) ||
			pending.SelectionKind != expected.SelectionKind || pending.SelectionKey != expected.SelectionKey {
			return ErrPublisherStateConflict
		}
		if err := s.importPublisherIdentity(ctx, q, replacement); err != nil {
			return err
		}
		if expected.SelectionKind != "explicit" {
			selected, err := q.GetSelectedPublisherIdentity(ctx, clientstatedb.GetSelectedPublisherIdentityParams{
				ServerOrigin: s.controlEndpoint, SelectionKind: expected.SelectionKind, SelectionKey: expected.SelectionKey,
				Now: sql.NullInt64{Int64: s.database.now().UnixNano(), Valid: true},
			})
			if err == nil && selected.IdentityID != expected.ID {
				return ErrPublisherStateConflict
			}
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err := q.SelectPublisherIdentity(ctx, clientstatedb.SelectPublisherIdentityParams{
				ServerOrigin: s.controlEndpoint, SelectionKind: expected.SelectionKind, SelectionKey: expected.SelectionKey,
				IdentityID: expected.ID, UpdatedAt: s.database.now().UnixNano(),
			}); err != nil {
				return err
			}
		}
		if err := q.DeletePendingPublisherEnrollment(ctx, clientstatedb.DeletePendingPublisherEnrollmentParams{ServerOrigin: s.controlEndpoint, EnrollmentID: pending.EnrollmentID}); err != nil {
			return err
		}
		return tx.Commit()
	}
	if errors.Is(err, sql.ErrNoRows) && expected.Algorithm == "" {
		if err := s.importPublisherIdentity(ctx, q, replacement); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	if row.SigningAlgorithm == publisherproof.Algorithm && bytes.Equal([]byte(row.PublicDocumentJson), replacement.PublicDocument) {
		installed, _, err := s.openPublisherIdentity(ctx, row, nil)
		if err != nil {
			return err
		}
		defer clear(installed.SigningKey)
		if subtle.ConstantTimeCompare(installed.SigningKey, replacement.SigningKey) != 1 {
			return ErrPublisherStateConflict
		}
		return tx.Commit()
	}
	if row.SigningAlgorithm != expected.Algorithm || row.PublicDocumentJson != string(expected.PublicDocument) {
		return ErrPublisherStateConflict
	}
	sealed, err := s.secrets.Seal(ctx, publisherKeyContext(expected.ID, replacement.PublicDocument), replacement.SigningKey)
	if err != nil {
		return err
	}
	n, err := q.ReplacePublisherIdentitySigningKey(ctx, clientstatedb.ReplacePublisherIdentitySigningKeyParams{
		ServerOrigin: s.controlEndpoint, IdentityID: expected.ID,
		ExpectedDocument: string(expected.PublicDocument), ExpectedAlgorithm: expected.Algorithm,
		PublicDocumentJson: string(replacement.PublicDocument), SigningKeyCiphertext: sealed,
		UpdatedAt: s.database.now().UTC().UnixNano(),
	})
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrPublisherStateConflict
	}
	return tx.Commit()
}
