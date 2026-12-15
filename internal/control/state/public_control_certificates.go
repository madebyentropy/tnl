package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

// PublicControlCertificates is scoped by daemon configuration, never by SNI
// or a process lease. only the local control listener consumes the installed pair.
type PublicControlCertificates struct {
	db   *Database
	host string
}

func (d *Database) PublicControlCertificates(host string) (*PublicControlCertificates, error) {
	u, err := naming.ParseInfrastructureOrigin("https://" + host)
	if err != nil || u.Hostname() != host || !strings.HasPrefix(host, "control.") {
		return nil, ErrRelayCertificateWorkInvalid
	}
	return &PublicControlCertificates{db: d, host: host}, nil
}

// keep the last installed pair through pending and failed renewals. the ACME
// account has its own encrypted storage and is joined only when claiming work.
type publicControlSnapshot struct {
	Order                         InfrastructureCertificateOrderWork
	CertificatePEM, PrivateKeyPEM []byte
}

func publicControlKeyContext(host string) string {
	return "control.public_control_certificates\x00" + host
}

func (s *PublicControlCertificates) seal(snapshot publicControlSnapshot) ([]byte, error) {
	snapshot.Order.Account = ACMEAccount{}
	snapshot.Order.WorkerID, snapshot.Order.WorkEpoch, snapshot.Order.WorkExpiresAt = "", 0, time.Time{}
	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, &certificateProgressInvalid{cause: err}
	}
	defer clear(data)
	return s.db.sealSecret(publicControlKeyContext(s.host), data)
}

func (s *PublicControlCertificates) open(row controlstatedb.ControlPublicControlCertificate) (publicControlSnapshot, error) {
	var snapshot publicControlSnapshot
	data, _, err := s.db.openSecret(row.StorageKeyID, publicControlKeyContext(s.host), row.Ciphertext)
	if err != nil {
		return snapshot, err
	}
	defer clear(data)
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return snapshot, &certificateProgressInvalid{cause: err}
	}
	work := snapshot.Order
	if !work.PublicControl || work.TLSServerName != s.host || work.ID != row.OrderID || work.CSRDigest != sha256.Sum256(work.CSRDER) {
		return snapshot, ErrRelayCertificateWorkInvalid
	}
	return snapshot, nil
}

func (s *PublicControlCertificates) Installed(ctx context.Context) ([]byte, []byte, error) {
	row, err := controlstatedb.New(s.db.pool).PublicControlCertificate(ctx, s.host)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	snapshot, err := s.open(row)
	if err != nil {
		return nil, nil, err
	}
	return snapshot.CertificatePEM, snapshot.PrivateKeyPEM, nil
}

func (s *PublicControlCertificates) Prepare(ctx context.Context, account string, now time.Time, retry time.Duration) (bool, error) {
	if !validStateText(account) || now.IsZero() || retry <= 0 {
		return false, ErrRelayCertificateWorkInvalid
	}
	q := controlstatedb.New(s.db.pool)
	var snapshot publicControlSnapshot
	row, err := q.PublicControlCertificate(ctx, s.host)
	if err == nil {
		if !row.Finished || row.AvailableAt.Time.After(now) {
			return false, nil
		}
		snapshot, err = s.open(row)
		if err != nil {
			return false, err
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	id, err := opaqueid.New(opaqueid.ControlCertificateOrderPrefix)
	if err != nil {
		return false, err
	}
	key, csr, err := exactCertificateRequest(s.host)
	if err != nil {
		return false, err
	}
	snapshot.Order = InfrastructureCertificateOrderWork{
		ID: id, PublicControl: true, TLSServerName: s.host, PrivateKeyPEM: key, CSRDER: csr, CSRDigest: sha256.Sum256(csr),
		State: "pending", OrderRevision: 1, AvailableAt: now, CreatedAt: now, UpdatedAt: now,
	}
	sealed, err := s.seal(snapshot)
	if err != nil {
		return false, err
	}
	n, err := q.PreparePublicControlCertificate(ctx, controlstatedb.PreparePublicControlCertificateParams{
		Hostname: s.host, OrderID: id, PreviousOrderID: row.OrderID, AccountID: account, Now: timestamptz(now),
		Ciphertext: sealed, StorageKeyID: s.db.storageKey.CurrentID(),
	})
	return n == 1, err
}

func (s *PublicControlCertificates) Claim(ctx context.Context, worker string, now time.Time, lease time.Duration) (work InfrastructureCertificateOrderWork, found bool, retErr error) {
	if !validStateText(worker) || now.IsZero() || lease <= 0 {
		return work, false, ErrRelayCertificateWorkInvalid
	}
	tx, err := s.db.pool.Begin(ctx)
	if err != nil {
		return work, false, err
	}
	defer rollback(ctx, tx, "claim public control certificate", &retErr)()
	row, err := controlstatedb.New(tx).ClaimPublicControlCertificate(ctx, controlstatedb.ClaimPublicControlCertificateParams{
		Hostname: s.host, Now: timestamptz(now), WorkOwner: text(worker), WorkExpiresAt: timestamptz(now.Add(lease)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return work, false, tx.Commit(ctx)
	}
	if err != nil {
		return work, false, err
	}
	snapshot, err := s.open(row)
	if err != nil {
		return work, false, err
	}
	work = snapshot.Order
	work.Account, err = s.db.getACMEAccountByID(ctx, tx, row.AccountID)
	if err != nil {
		return work, false, err
	}
	work.WorkerID, work.WorkEpoch, work.WorkExpiresAt = worker, uint64(row.WorkEpoch), row.WorkExpiresAt.Time
	work.Attempts = work.WorkEpoch
	return work, true, tx.Commit(ctx)
}

func (s *PublicControlCertificates) Save(ctx context.Context, work InfrastructureCertificateOrderWork, now time.Time) (InfrastructureCertificateOrderWork, error) {
	if !work.PublicControl || work.RelayServiceID != "" || work.IngressPoolID != "" || work.IngressOrigin != "" || work.TLSServerName != s.host ||
		now.IsZero() || validateInfrastructureWork(work) != nil || validateInfrastructureAuthorizations(work) != nil {
		return work, ErrRelayCertificateWorkInvalid
	}
	q := controlstatedb.New(s.db.pool)
	row, err := q.PublicControlCertificate(ctx, s.host)
	if err != nil {
		return work, err
	}
	if row.OrderID != work.ID || row.WorkEpoch != int64(work.WorkEpoch) || row.WorkOwner.String != work.WorkerID {
		return work, ErrRelayCertificateWorkStale
	}
	snapshot, err := s.open(row)
	if err != nil {
		return work, err
	}
	previous := snapshot.Order
	if previous.OrderRevision != work.OrderRevision || previous.CSRDigest != work.CSRDigest || !bytes.Equal(previous.CSRDER, work.CSRDER) ||
		!bytes.Equal(previous.PrivateKeyPEM, work.PrivateKeyPEM) || row.AccountID != work.Account.ID {
		return work, ErrRelayCertificateWorkInvalid
	}
	if err := validateAuthorizationContinuity(previous, work); err != nil {
		return work, err
	}
	if work.State == RelayCertificateComplete {
		if err := validateRelayCertificateMaterial(work, now); err != nil {
			return work, err
		}
		snapshot.CertificatePEM, snapshot.PrivateKeyPEM = work.CertificatePEM, work.PrivateKeyPEM
		work.AvailableAt = *work.RenewAt
	}
	work.OrderRevision++
	work.UpdatedAt = now
	snapshot.Order = work
	sealed, err := s.seal(snapshot)
	if err != nil {
		return work, err
	}
	n, err := q.SavePublicControlCertificate(ctx, controlstatedb.SavePublicControlCertificateParams{
		Hostname: s.host, OrderID: work.ID, WorkOwner: text(work.WorkerID), WorkEpoch: int64(work.WorkEpoch), Now: timestamptz(now),
		Finished: work.State == RelayCertificateComplete || work.State == RelayCertificateFailed, AvailableAt: timestamptz(work.AvailableAt),
		Ciphertext: sealed, StorageKeyID: s.db.storageKey.CurrentID(),
	})
	if err == nil && n != 1 {
		return work, ErrRelayCertificateWorkStale
	}
	return work, err
}

func (s *PublicControlCertificates) DNSChallenge(ctx context.Context, id string) (RelayDNSChallengeContext, error) {
	var result RelayDNSChallengeContext
	row, err := controlstatedb.New(s.db.pool).PublicControlCertificate(ctx, s.host)
	if err != nil {
		return result, err
	}
	if row.OrderID != id || row.Finished {
		return result, ErrRelayCertificateWorkStale
	}
	snapshot, err := s.open(row)
	if err != nil {
		return result, err
	}
	work := snapshot.Order
	if work.ChallengeDigest == ([32]byte{}) || !validStateText(work.PresentationReference) {
		return result, ErrRelayCertificateWorkInvalid
	}
	active := work.State == RelayCertificatePresenting || work.State == RelayCertificatePresented
	return RelayDNSChallengeContext{
		OrderID: id, TLSServerName: s.host, State: work.State, ChallengeDigest: work.ChallengeDigest,
		PresentationReference: work.PresentationReference,
		Presentations:         []DNSChallengePresentation{{ChallengeDigest: work.ChallengeDigest, Active: active}},
	}, nil
}
