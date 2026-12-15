package state

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/security/certificateidentity"
)

type certificateProgressInvalid struct{ cause error }

func (*certificateProgressInvalid) Error() string {
	return "certificate authorization progress is invalid"
}
func (*certificateProgressInvalid) Code() string    { return "certificate.progress_invalid" }
func (e *certificateProgressInvalid) Unwrap() error { return e.cause }
func (*certificateProgressInvalid) Is(target error) bool {
	return target == ErrRelayCertificateWorkInvalid
}
func (*certificateProgressInvalid) FailureReason() failure.Reason {
	return failure.ServerCertificateFailed
}

// adoption runs inside the exclusive order claim transaction. parking the old
// schedule never extends the bounded work lease, and old claims cannot see the
// finite companion schedule even after that lease expires.
func adoptInfrastructureCertificateOrder(ctx context.Context, q *controlstatedb.Queries, work *InfrastructureCertificateOrderWork) error {
	if err := q.AdoptInfrastructureCertificateOrder(ctx, controlstatedb.AdoptInfrastructureCertificateOrderParams{
		OrderID: work.ID, RelayOrderID: nullableText(orderIDForRole(*work, false)),
		IngressOrderID: nullableText(orderIDForRole(*work, true)), AvailableAt: timestamptz(work.AvailableAt),
	}); err != nil {
		return err
	}
	var err error
	if work.IngressPoolID != "" {
		_, err = q.ParkIngressCertificateOrder(ctx, controlstatedb.ParkIngressCertificateOrderParams{
			OrderID: work.ID, WorkOwner: text(work.WorkerID), WorkEpoch: int64(work.WorkEpoch),
		})
	} else {
		_, err = q.ParkRelayCertificateOrder(ctx, controlstatedb.ParkRelayCertificateOrderParams{
			OrderID: work.ID, WorkOwner: text(work.WorkerID), WorkEpoch: int64(work.WorkEpoch),
		})
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRelayCertificateWorkStale
	}
	if err != nil {
		return err
	}
	return loadInfrastructureCertificateProgress(ctx, q, work)
}

func orderIDForRole(work InfrastructureCertificateOrderWork, ingress bool) string {
	if (work.IngressPoolID != "") == ingress {
		return work.ID
	}
	return ""
}

func loadInfrastructureCertificateProgress(ctx context.Context, q *controlstatedb.Queries, work *InfrastructureCertificateOrderWork) error {
	row, err := q.GetInfrastructureCertificateProgress(ctx, work.ID)
	if err != nil {
		return err
	}
	if row.Protocol != 2 {
		return ErrRelayCertificateWorkInvalid
	}
	if err := json.Unmarshal(row.Authorizations, &work.Authorizations); err != nil {
		return &certificateProgressInvalid{cause: err}
	}
	work.AvailableAt = row.AvailableAt.Time
	return validateInfrastructureAuthorizations(*work)
}

// the order's fenced save and this payload commit together. the existing work
// revision is the only writer fence; authorizations have no independent lease.
func saveInfrastructureCertificateProgress(ctx context.Context, q *controlstatedb.Queries, work InfrastructureCertificateOrderWork) error {
	if err := validateInfrastructureAuthorizations(work); err != nil {
		return err
	}
	previous := work
	// json.Unmarshal may reuse a slice's backing array; never let loading the
	// old snapshot overwrite this claim's new authorization progress.
	previous.Authorizations = nil
	if err := loadInfrastructureCertificateProgress(ctx, q, &previous); err != nil {
		return err
	}
	if err := validateAuthorizationContinuity(previous, work); err != nil {
		return err
	}
	payload, err := json.Marshal(work.Authorizations)
	if err != nil {
		return &certificateProgressInvalid{cause: err}
	}
	if work.Authorizations == nil {
		payload = []byte("[]")
	}
	_, err = q.SaveInfrastructureCertificateProgress(ctx, controlstatedb.SaveInfrastructureCertificateProgressParams{
		OrderID: work.ID, AvailableAt: timestamptz(work.AvailableAt), Authorizations: payload,
	})
	return err
}

func validateAuthorizationContinuity(previous, work InfrastructureCertificateOrderWork) error {
	if len(previous.Authorizations) != 0 {
		if len(previous.Authorizations) != len(work.Authorizations) {
			return ErrRelayCertificateWorkInvalid
		}
		for index, old := range previous.Authorizations {
			next := work.Authorizations[index]
			if old.Identifier != next.Identifier || old.AuthorizationURL != next.AuthorizationURL ||
				old.ChallengeType != next.ChallengeType || old.ChallengeURL != next.ChallengeURL ||
				old.ChallengeToken != next.ChallengeToken || old.ChallengeDigest != next.ChallengeDigest ||
				old.PresentationReference != next.PresentationReference {
				return ErrRelayCertificateWorkInvalid
			}
		}
	}
	return nil
}

func validateInfrastructureAuthorizations(work InfrastructureCertificateOrderWork) error {
	if len(work.Authorizations) == 0 {
		return nil // legacy orders are discovered without discarding their payload.
	}
	names, err := work.Identifiers()
	if err != nil || len(names) != len(work.Authorizations) {
		return ErrRelayCertificateWorkInvalid
	}
	seenNames, seenURLs := map[string]bool{}, map[string]bool{}
	for _, authorization := range work.Authorizations {
		if validateACMEAuthorizationWork(authorization) != nil ||
			!slices.Contains(names, authorization.Identifier) || seenNames[authorization.Identifier] || seenURLs[authorization.AuthorizationURL] ||
			authorization.ChallengeType != "" && authorization.ChallengeType != certificateidentity.ChallengeDNS01 {
			return ErrRelayCertificateWorkInvalid
		}
		seenNames[authorization.Identifier], seenURLs[authorization.AuthorizationURL] = true, true
	}
	return nil
}

func appendInfrastructureCertificatePresentations(ctx context.Context, q *controlstatedb.Queries, result *RelayDNSChallengeContext) error {
	rows, err := q.ListInfrastructureCertificatePresentations(ctx, result.TLSServerName)
	if err != nil {
		return err
	}
	for _, row := range rows {
		var authorizations []ACMEAuthorizationWork
		if err := json.Unmarshal(row.Authorizations, &authorizations); err != nil {
			return &certificateProgressInvalid{cause: err}
		}
		active := slices.Contains([]string{"authorizing", "presenting", "presented", "validating", "ready_to_finalize", "finalizing"}, row.State)
		for _, authorization := range authorizations {
			if validateACMEAuthorizationWork(authorization) != nil ||
				strings.TrimPrefix(authorization.Identifier, "*.") != result.TLSServerName {
				return ErrRelayCertificateWorkInvalid
			}
			if authorization.ChallengeType != certificateidentity.ChallengeDNS01 {
				continue
			}
			result.Presentations = append(result.Presentations, DNSChallengePresentation{
				ChallengeDigest: authorization.ChallengeDigest, Active: active,
			})
		}
	}
	return nil
}
