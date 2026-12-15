package state

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

var ErrIngressCertificateUnavailable = errors.New("controlstate: ingress certificate is unavailable for this lease")

type IngressTransportCertificate struct {
	Origin         string
	IngressPoolID  string
	Hostname       string
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	NotAfter       time.Time
}

func ingressCertificateKeyContext(origin string) string {
	return "control.ingress_certificates.key\x00" + origin
}
func ingressOrderKeyContext(id string) string {
	return "control.ingress_certificate_orders.key\x00" + id
}

func (d *Database) ConfigureIngressCertificates(ctx context.Context, endpoints map[string]string, managed bool) error {
	for origin, pool := range endpoints {
		u, err := naming.ParseInfrastructureOrigin(origin)
		if err != nil || !validStateText(pool) {
			return ErrIngressCertificateUnavailable
		}
		if _, err := controlstatedb.New(d.pool).ConfigureIngressCertificate(ctx, controlstatedb.ConfigureIngressCertificateParams{
			Origin: origin, IngressPoolID: pool, Hostname: u.Hostname(), Managed: managed, Now: timestamptz(time.Now()),
		}); err != nil {
			return err
		}
	}
	return nil
}

// GetIngressTransportCertificate checks the current exact lease in SQL before
// decrypting material for an explicitly configured origin in that lease's pool.
func (d *Database) GetIngressTransportCertificate(ctx context.Context, origin string, identity IngressLeaseIdentity) (IngressTransportCertificate, error) {
	if validateIngressLeaseIdentity(identity) != nil {
		return IngressTransportCertificate{}, ErrIngressCertificateUnavailable
	}
	q := controlstatedb.New(d.pool)
	row, err := q.GetIngressCertificate(ctx, controlstatedb.GetIngressCertificateParams{
		Origin: origin, IngressID: identity.IngressID, IngressRunID: identity.IngressRunID, IngressLeaseRevision: int64(identity.IngressLeaseRevision),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return IngressTransportCertificate{}, ErrIngressCertificateUnavailable
	}
	if err != nil {
		return IngressTransportCertificate{}, err
	}
	key, previous, err := d.openSecret(row.PrivateKeyStorageKeyID.String, ingressCertificateKeyContext(origin), row.PrivateKeyCiphertext)
	if err != nil {
		return IngressTransportCertificate{}, err
	}
	if previous {
		ciphertext, err := d.sealSecret(ingressCertificateKeyContext(origin), key)
		if err != nil {
			return IngressTransportCertificate{}, err
		}
		if err := q.RotateIngressCertificateKey(ctx, controlstatedb.RotateIngressCertificateKeyParams{
			Origin: origin, Ciphertext: ciphertext, KeyID: text(d.storageKey.CurrentID()), PreviousCiphertext: row.PrivateKeyCiphertext,
		}); err != nil {
			return IngressTransportCertificate{}, err
		}
	}
	return IngressTransportCertificate{origin, row.IngressPoolID, row.Hostname, row.CertificatePem, key, row.NotAfter.Time}, nil
}

func (d *Database) PrepareIngressCertificateOrder(ctx context.Context, account string, now time.Time, retry time.Duration) (created bool, retErr error) {
	if !validStateText(account) || now.IsZero() || retry <= 0 {
		return false, ErrRelayCertificateWorkInvalid
	}
	if err := d.requireOpen(); err != nil {
		return false, err
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer rollback(ctx, tx, "prepare ingress certificate", &retErr)()
	q := controlstatedb.New(tx)
	entry, err := q.ClaimIngressCertificate(ctx, controlstatedb.ClaimIngressCertificateParams{Now: timestamptz(now), RetryAfter: timestamptz(now.Add(-retry))})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, tx.Commit(ctx)
	}
	if err != nil {
		return false, err
	}
	id, err := opaqueid.New(opaqueid.IngressCertificateOrderPrefix)
	if err != nil {
		return false, err
	}
	keyPEM, csr, err := exactCertificateRequest(entry.Hostname)
	if err != nil {
		return false, err
	}
	ciphertext, err := d.sealSecret(ingressOrderKeyContext(id), keyPEM)
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(csr)
	err = q.InsertIngressCertificateOrder(ctx, controlstatedb.InsertIngressCertificateOrderParams{
		ID: id, Origin: entry.Origin, AccountID: account, PrivateKeyCiphertext: ciphertext,
		PrivateKeyStorageKeyID: d.storageKey.CurrentID(), TlsServerName: entry.Hostname,
		CsrDer: csr, CsrDigest: digest[:], CreatedAt: timestamptz(now),
	})
	if err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

func exactCertificateRequest(hostname string) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{hostname}}, key)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), csr, err
}

func (d *Database) ClaimIngressCertificateOrderWork(ctx context.Context, worker string, now time.Time, lease time.Duration) (_ InfrastructureCertificateOrderWork, _ bool, retErr error) {
	if !validStateText(worker) || now.IsZero() || lease <= 0 {
		return InfrastructureCertificateOrderWork{}, false, ErrRelayCertificateWorkInvalid
	}
	if err := d.requireOpen(); err != nil {
		return InfrastructureCertificateOrderWork{}, false, err
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return InfrastructureCertificateOrderWork{}, false, err
	}
	defer rollback(ctx, tx, "claim ingress certificate", &retErr)()
	q := controlstatedb.New(tx)
	row, err := q.ClaimIngressCertificateOrder(ctx, controlstatedb.ClaimIngressCertificateOrderParams{
		Now: timestamptz(now), WorkOwner: text(worker), WorkExpiresAt: timestamptz(now.Add(lease)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return InfrastructureCertificateOrderWork{}, false, tx.Commit(ctx)
	}
	if err != nil {
		return InfrastructureCertificateOrderWork{}, false, err
	}
	account, err := d.getACMEAccountByID(ctx, tx, row.AccountID)
	if err != nil {
		return InfrastructureCertificateOrderWork{}, false, err
	}
	pool, err := q.GetIngressCertificateScope(ctx, row.Origin)
	if err != nil {
		return InfrastructureCertificateOrderWork{}, false, err
	}
	work, err := d.ingressCertificateOrderWork(ctx, q, row, pool, account)
	if err != nil {
		return work, false, err
	}
	if err := adoptInfrastructureCertificateOrder(ctx, q, &work); err != nil {
		return work, false, err
	}
	return work, true, tx.Commit(ctx)
}

func (d *Database) ingressCertificateOrderWork(ctx context.Context, q *controlstatedb.Queries, row controlstatedb.ControlIngressCertificateOrder, pool string, account ACMEAccount) (InfrastructureCertificateOrderWork, error) {
	if row.OrderRevision <= 0 || row.WorkEpoch <= 0 || row.Attempts <= 0 ||
		!row.AvailableAt.Valid || !row.CreatedAt.Valid || !row.UpdatedAt.Valid || len(row.CsrDigest) != 32 {
		return InfrastructureCertificateOrderWork{}, ErrRelayCertificateWorkInvalid
	}
	key, previous, err := d.openSecret(row.PrivateKeyStorageKeyID, ingressOrderKeyContext(row.ID), row.PrivateKeyCiphertext)
	if err != nil {
		return InfrastructureCertificateOrderWork{}, err
	}
	if previous {
		ciphertext, err := d.sealSecret(ingressOrderKeyContext(row.ID), key)
		if err != nil {
			return InfrastructureCertificateOrderWork{}, err
		}
		if err := q.RotateIngressOrderKey(ctx, controlstatedb.RotateIngressOrderKeyParams{ID: row.ID, Ciphertext: ciphertext, KeyID: d.storageKey.CurrentID(), PreviousCiphertext: row.PrivateKeyCiphertext}); err != nil {
			return InfrastructureCertificateOrderWork{}, err
		}
	}
	work := InfrastructureCertificateOrderWork{
		ID: row.ID, Account: account, IngressOrigin: row.Origin, IngressPoolID: pool, TLSServerName: row.TlsServerName,
		PrivateKeyPEM: key, CSRDER: slices.Clone(row.CsrDer), State: RelayCertificateOrderState(row.State),
		OrderRevision: uint64(row.OrderRevision), OrderURL: row.OrderUrl.String, FinalizeURL: row.FinalizeUrl.String,
		CertificateURL: row.CertificateUrl.String, AuthorizationURL: row.AuthorizationUrl.String,
		AuthorizationExpiresAt: optionalTime(row.AuthorizationExpiresAt),
		ChallengeURL:           row.ChallengeUrl.String, ChallengeToken: row.ChallengeToken.String,
		PresentationReference: row.PresentationReference.String, CertificatePEM: slices.Clone(row.CertificatePem),
		NotBefore: optionalTime(row.NotBefore), NotAfter: optionalTime(row.NotAfter), RenewAt: optionalTime(row.RenewAt),
		Attempts: uint64(row.Attempts), AvailableAt: row.AvailableAt.Time, LastError: row.LastError.String,
		CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time, WorkerID: row.WorkOwner.String,
		WorkEpoch: uint64(row.WorkEpoch), WorkExpiresAt: row.WorkExpiresAt.Time,
	}
	copy(work.CSRDigest[:], row.CsrDigest)
	copy(work.ChallengeDigest[:], row.ChallengeDigest)
	if !work.State.valid() {
		return work, ErrRelayCertificateWorkInvalid
	}
	return work, nil
}

func (d *Database) SaveIngressCertificateOrderWork(ctx context.Context, work InfrastructureCertificateOrderWork, now time.Time) (result InfrastructureCertificateOrderWork, retErr error) {
	if work.IngressPoolID == "" || work.IngressOrigin == "" || work.RelayServiceID != "" ||
		validateRelayCertificateOrderWork(work) != nil || now.IsZero() {
		return result, ErrRelayCertificateWorkInvalid
	}
	if _, err := work.Identifiers(); err != nil {
		return result, err
	}
	if err := d.requireOpen(); err != nil {
		return result, err
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "save ingress certificate", &retErr)()
	q := controlstatedb.New(tx)
	// preparation locks the certificate before inserting an order. saving uses
	// that same order, and rechecks the work lease after any wait.
	entry, err := q.LockIngressCertificate(ctx, work.IngressOrigin)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrRelayCertificateWorkStale
	}
	if err != nil {
		return result, err
	}
	if entry.IngressPoolID != work.IngressPoolID || entry.Hostname != work.TLSServerName {
		return result, ErrRelayCertificateWorkInvalid
	}
	row, err := q.SaveIngressCertificateOrder(ctx, controlstatedb.SaveIngressCertificateOrderParams{
		ID: work.ID, Origin: work.IngressOrigin, TlsServerName: work.TLSServerName, CsrDigest: work.CSRDigest[:],
		State: string(work.State), ExpectedOrderRevision: positive(work.OrderRevision),
		Now: timestamptz(now), WorkOwner: text(work.WorkerID), WorkEpoch: int64(work.WorkEpoch),
		OrderUrl: nullableText(work.OrderURL), FinalizeUrl: nullableText(work.FinalizeURL),
		CertificateUrl: nullableText(work.CertificateURL), AuthorizationUrl: nullableText(work.AuthorizationURL),
		AuthorizationExpiresAt: nullableTime(work.AuthorizationExpiresAt),
		ChallengeUrl:           nullableText(work.ChallengeURL), ChallengeToken: nullableText(work.ChallengeToken),
		ChallengeDigest:       nullableBytes(work.ChallengeDigest[:], work.AuthorizationURL != ""),
		PresentationReference: nullableText(work.PresentationReference), CertificatePem: nullableBytes(work.CertificatePEM, len(work.CertificatePEM) != 0),
		NotBefore: nullableTime(work.NotBefore), NotAfter: nullableTime(work.NotAfter), RenewAt: nullableTime(work.RenewAt),
		LastError: nullableText(work.LastError),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrRelayCertificateWorkStale
	}
	if err != nil {
		return result, err
	}
	if err := saveInfrastructureCertificateProgress(ctx, q, work); err != nil {
		return result, err
	}
	if work.State == "complete" {
		if err := validateRelayCertificateMaterial(work, now); err != nil {
			return result, err
		}
		ciphertext, err := d.sealSecret(ingressCertificateKeyContext(row.Origin), work.PrivateKeyPEM)
		if err != nil {
			return result, err
		}
		if _, err := q.InstallIngressCertificate(ctx, controlstatedb.InstallIngressCertificateParams{
			Origin: row.Origin, Hostname: work.TLSServerName, CertificatePem: work.CertificatePEM,
			PrivateKeyCiphertext: ciphertext, PrivateKeyStorageKeyID: text(d.storageKey.CurrentID()),
			NotAfter: nullableTime(work.NotAfter), RenewAt: nullableTime(work.RenewAt), Now: timestamptz(now),
		}); err != nil {
			return result, err
		}
	}
	result, err = d.ingressCertificateOrderWork(ctx, q, row, entry.IngressPoolID, work.Account)
	if err != nil {
		return result, err
	}
	if err := loadInfrastructureCertificateProgress(ctx, q, &result); err != nil {
		return result, err
	}
	return result, tx.Commit(ctx)
}

func (d *Database) GetIngressDNSChallengeContext(ctx context.Context, id string) (RelayDNSChallengeContext, error) {
	q := controlstatedb.New(d.pool)
	row, err := q.ReadIngressCertificateChallenge(ctx, id)
	if err != nil {
		return RelayDNSChallengeContext{}, err
	}
	if len(row.ChallengeDigest) != 32 || !validStateText(row.PresentationReference.String) ||
		!RelayCertificateOrderState(row.State).valid() {
		return RelayDNSChallengeContext{}, ErrRelayCertificateWorkInvalid
	}
	rows, err := q.ListIngressCertificateChallenges(ctx, row.Origin)
	if err != nil {
		return RelayDNSChallengeContext{}, err
	}
	result := RelayDNSChallengeContext{OrderID: id, TLSServerName: row.TlsServerName,
		State: RelayCertificateOrderState(row.State), PresentationReference: row.PresentationReference.String}
	copy(result.ChallengeDigest[:], row.ChallengeDigest)
	for _, other := range rows {
		if len(other.ChallengeDigest) != 32 {
			return result, ErrRelayCertificateWorkInvalid
		}
		presentation := DNSChallengePresentation{
			Active: slices.Contains([]string{"authorizing", "presenting", "presented", "validating", "ready_to_finalize", "finalizing"}, other.State),
		}
		copy(presentation.ChallengeDigest[:], other.ChallengeDigest)
		result.Presentations = append(result.Presentations, presentation)
	}
	if err := appendInfrastructureCertificatePresentations(ctx, q, &result); err != nil {
		return RelayDNSChallengeContext{}, err
	}
	return result, nil
}
