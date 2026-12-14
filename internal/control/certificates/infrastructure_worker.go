package certificates

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/madebyentropy/tnl/internal/control/certificates/acme"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/certificateidentity"
	"github.com/madebyentropy/tnl/internal/workerloop"
)

const defaultFailedRetryInterval = time.Hour

var errInfrastructureStoreRequired = errors.New("certificates: infrastructure certificate store is required")

type infrastructureStore interface {
	Prepare(context.Context, string, time.Time, time.Duration) (bool, error)
	Claim(context.Context, string, time.Time, time.Duration) (controlstate.InfrastructureCertificateOrderWork, bool, error)
	Save(context.Context, controlstate.InfrastructureCertificateOrderWork, time.Time) (controlstate.InfrastructureCertificateOrderWork, error)
}

type InfrastructureDNSChallenges interface {
	Present(context.Context, string) error
	Verify(context.Context, string) (bool, error)
	Cleanup(context.Context, string) error
}

type InfrastructureConfig struct {
	WorkerID            string
	AccountID           string
	Profile             string
	HTTPClient          *http.Client
	DNSChallenges       InfrastructureDNSChallenges
	Logger              *slog.Logger
	Observer            InfrastructureWorkObserver
	LeaseDuration       time.Duration
	OperationTimeout    time.Duration
	PollInterval        time.Duration
	IdleInterval        time.Duration
	FailedRetryInterval time.Duration
}

type InfrastructureWorkObserver interface {
	ObserveCertificateClaim(kind string, outcome observability.CertificateClaimOutcome)
	ObserveCertificateIterationContext(context.Context, string, string, observability.CertificateWorkOutcome, time.Duration)
	ObserveCertificateTransition(kind, state string)
}

type InfrastructureWorker struct {
	kind   string
	store  infrastructureStore
	config InfrastructureConfig
	now    func() time.Time
	client acmeClientFactory
}

func NewControlWorker(store *controlstate.PublicControlCertificates, config InfrastructureConfig) (*InfrastructureWorker, error) {
	if store == nil {
		return nil, errInfrastructureStoreRequired
	}
	return newInfrastructureWorker("control", store, config)
}

func newInfrastructureWorker(kind string, store infrastructureStore, config InfrastructureConfig) (*InfrastructureWorker, error) {
	if store == nil || !validText(config.WorkerID) || !validText(config.AccountID) || !validText(config.Profile) ||
		config.HTTPClient == nil || config.DNSChallenges == nil {
		return nil, errors.New("certificates: invalid infrastructure worker configuration")
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	timing := workerTimingWithDefaults(
		config.LeaseDuration, config.OperationTimeout, config.PollInterval, config.IdleInterval,
	)
	config.LeaseDuration, config.OperationTimeout = timing.leaseDuration, timing.operationTimeout
	config.PollInterval, config.IdleInterval = timing.pollInterval, timing.idleInterval
	if config.FailedRetryInterval <= 0 {
		config.FailedRetryInterval = defaultFailedRetryInterval
	}
	if config.OperationTimeout >= config.LeaseDuration {
		return nil, errors.New("certificates: infrastructure worker operation timeout must be shorter than the work lease")
	}
	worker := &InfrastructureWorker{kind: kind, store: store, config: config, now: func() time.Time { return time.Now().UTC() }}
	worker.client = newACMEClientFactory(config.HTTPClient)
	return worker, nil
}

func (w *InfrastructureWorker) Run(ctx context.Context) error {
	return runWorkerLoop(
		ctx, w, w.config.OperationTimeout, w.config.IdleInterval,
	)
}

func (w *InfrastructureWorker) processOne(ctx context.Context) (_ bool, retErr error) {
	kind := w.kind
	if kind == "" {
		kind = "relay"
	}
	var finish func(error)
	switch kind {
	case "control":
		ctx, finish = observability.WorkerAttempt(ctx, "certificate.control.attempt")
	case "ingress":
		ctx, finish = observability.WorkerAttempt(ctx, "certificate.ingress.attempt")
	default:
		ctx, finish = observability.WorkerAttempt(ctx, "certificate.relay.attempt")
	}
	var attemptErr error
	defer func() { finishCertificateAttempt(ctx, finish, errors.Join(retErr, attemptErr)) }()
	now := w.now()
	if _, err := w.store.Prepare(
		ctx, w.config.AccountID, now, w.config.FailedRetryInterval,
	); err != nil {
		return false, err
	}
	work, found, err := w.store.Claim(ctx, w.config.WorkerID, now, w.config.LeaseDuration)
	if w.config.Observer != nil && !workerloop.LifetimeEnded(ctx) {
		outcome := observability.CertificateClaimed
		if err != nil {
			outcome = observability.CertificateError
		} else if !found {
			outcome = observability.CertificateEmpty
		}
		w.config.Observer.ObserveCertificateClaim(kind, outcome)
	}
	if err != nil || !found {
		return found, err
	}
	stage, started := work.State, time.Now()
	client, err := w.client(work.Account)
	if err == nil && work.Account.AccountURL == "" {
		err = errors.New("certificates: infrastructure worker ACME account is not registered")
	}
	if err == nil {
		err = w.advance(ctx, client, &work, now)
	}
	attemptErr = err
	completedAt := w.now()
	if err != nil {
		if ctx.Err() != nil {
			return true, ctx.Err()
		}
		w.applyFailure(&work, err, completedAt)
	}
	if work.State == "complete" {
		// collection or DNS cleanup may outlast certificate expiry. once cleanup
		// finishes, retire unusable material without repeating it.
		if _, _, validationErr := validateInfrastructureCertificate(work.CertificatePEM, work.CSRDER, work.TLSServerName, completedAt); validationErr != nil {
			work.State = "failed"
			work.LastError = storedFailureReason(fmt.Errorf("certificates: infrastructure certificate unusable after cleanup: %w", validationErr))
			work.AvailableAt = completedAt.Add(w.config.FailedRetryInterval)
		}
	}
	saved, saveErr := w.store.Save(ctx, work, completedAt)
	if saveErr != nil {
		if w.config.Observer != nil && ctx.Err() == nil {
			w.config.Observer.ObserveCertificateIterationContext(ctx, kind, string(stage), "save_failed", time.Since(started))
		}
		return true, saveErr
	}
	if w.config.Observer != nil {
		outcome := observability.CertificateProgress
		if saved.State == "failed" {
			outcome = observability.CertificateTerminal
		} else if err != nil {
			outcome = observability.CertificateRetry
		}
		w.config.Observer.ObserveCertificateIterationContext(ctx, kind, string(stage), outcome, time.Since(started))
		if stage != saved.State {
			switch saved.State {
			case "cleaning":
				w.config.Observer.ObserveCertificateTransition(kind, "available")
			case "complete":
				w.config.Observer.ObserveCertificateTransition(kind, "cleanup_complete")
			case "failed":
				w.config.Observer.ObserveCertificateTransition(kind, "failed")
			}
		}
	}
	return true, nil
}

func (w *InfrastructureWorker) advance(ctx context.Context, client acmeAPI, work *controlstate.InfrastructureCertificateOrderWork, now time.Time) error {
	if work.State != "failed_cleaning" && work.State != "failed" {
		work.LastError = ""
	}
	switch work.State {
	case "authorizing", "presenting", "presented", "validating", "authorization_cleaning":
		if len(work.Authorizations) == 0 {
			if work.AuthorizationExpiresAt != nil && !work.AuthorizationExpiresAt.After(now) {
				return terminalf("infrastructure authorization expired")
			}
			return w.authorize(ctx, client, work, now)
		}
		return w.advanceInfrastructureAuthorizations(ctx, client, work, now)
	}
	switch work.State {
	case "pending":
		names, err := work.Identifiers()
		if err != nil {
			return terminalf("infrastructure CSR identity is invalid")
		}
		order, err := client.NewOrder(ctx, names, w.config.Profile)
		if err != nil {
			return err
		}
		return w.applyOrder(work, order, now)
	case "ready_to_finalize":
		return w.finalize(ctx, client, work, now)
	case "finalizing":
		return w.collect(ctx, client, work, now)
	case "cleaning":
		certificate, err := work.IssuedCertificate()
		if err != nil {
			return terminalf("infrastructure cleanup certificate payload is incomplete")
		}
		if work.ChallengeURL != "" {
			if err := w.config.DNSChallenges.Cleanup(ctx, work.ID); err != nil {
				return err
			}
		}
		work.State = "complete"
		work.AvailableAt = certificate.RenewAt
		return nil
	case "failed_cleaning":
		if err := w.config.DNSChallenges.Cleanup(ctx, work.ID); err != nil {
			return err
		}
		work.State = "failed"
		work.AvailableAt = now.Add(w.config.FailedRetryInterval)
		return nil
	default:
		return terminalf("cannot process order in state %q", work.State)
	}
}

func (w *InfrastructureWorker) authorize(ctx context.Context, client acmeAPI, work *controlstate.InfrastructureCertificateOrderWork, now time.Time) error {
	order, err := client.GetOrder(ctx, work.OrderURL)
	if err != nil {
		return err
	}
	if err := validateInfrastructureOrder(order, *work); err != nil {
		return err
	}
	if order.Status != "pending" && order.Status != "ready" {
		work.State = "authorizing"
		return w.applyOrder(work, order, now)
	}
	names, err := work.Identifiers()
	if err != nil {
		return terminalf("infrastructure CSR identity is invalid")
	}
	authorizations, err := discoverAuthorizations(ctx, client, names, certificateidentity.ChallengeDNS01, order, now)
	if err != nil {
		return err
	}
	for index := range authorizations {
		authorization := &authorizations[index]
		if authorization.ChallengeType == "" {
			continue
		}
		authorization.PresentationReference, err = opaqueid.New(opaqueid.RelayACMEPresentationPrefix)
		if err != nil {
			return err
		}
		// retain a legacy presentation and its progress instead of removing it
		// during adoption. newly discovered siblings are still presented first.
		if authorization.AuthorizationURL == work.AuthorizationURL {
			if authorization.ChallengeURL != work.ChallengeURL || authorization.ChallengeToken != work.ChallengeToken ||
				authorization.ChallengeDigest != work.ChallengeDigest {
				return terminalf("persisted infrastructure challenge identity changed")
			}
			authorization.PresentationReference = work.PresentationReference
			if work.AuthorizationExpiresAt == nil {
				work.AuthorizationExpiresAt = authorization.ExpiresAt
			} else if work.AuthorizationExpiresAt.Before(*authorization.ExpiresAt) {
				authorization.ExpiresAt = work.AuthorizationExpiresAt
			}
			if work.State == "presented" || work.State == "validating" {
				authorization.State = controlstate.ACMEAuthorizationState(work.State)
				authorization.PresentedAt = timePointer(now)
			}
		}
		if work.AuthorizationURL == "" {
			work.AuthorizationURL, work.ChallengeURL, work.ChallengeToken = authorization.AuthorizationURL, authorization.ChallengeURL, authorization.ChallengeToken
			work.ChallengeDigest, work.PresentationReference = authorization.ChallengeDigest, authorization.PresentationReference
			work.AuthorizationExpiresAt = authorization.ExpiresAt
		}
	}
	work.Authorizations = authorizations
	work.State = infrastructureAuthorizationStage(authorizations)
	work.AvailableAt = now
	return nil
}

func infrastructureAuthorizationStage(authorizations []controlstate.ACMEAuthorizationWork) controlstate.RelayCertificateOrderState {
	for _, phase := range []controlstate.ACMEAuthorizationState{"presenting", "presented", "validating"} {
		if slices.ContainsFunc(authorizations, func(a controlstate.ACMEAuthorizationWork) bool { return a.State == phase }) {
			return controlstate.RelayCertificateOrderState(phase)
		}
	}
	return "authorizing"
}

func (w *InfrastructureWorker) advanceInfrastructureAuthorizations(ctx context.Context, client acmeAPI, work *controlstate.InfrastructureCertificateOrderWork, now time.Time) error {
	for _, authorization := range work.Authorizations {
		if authorization.ExpiresAt == nil || !authorization.ExpiresAt.After(now) {
			return terminalf("infrastructure authorization expired")
		}
	}
	if err := validateActiveAuthorizations(work.Authorizations); err != nil {
		return err
	}
	order, err := client.GetOrder(ctx, work.OrderURL)
	if err != nil {
		return err
	}
	if err := validateInfrastructureOrder(order, *work); err != nil {
		return err
	}
	if !sameAuthorizationURLs(order.Authorizations, work.Authorizations) {
		return terminalf("order authorization URLs changed")
	}
	if order.Status != "pending" {
		if order.Status == "invalid" {
			return invalidOrder(ctx, client, work.Authorizations)
		}
		if order.Status == "ready" || order.Status == "processing" || order.Status == "valid" {
			markAuthorizationsValid(work.Authorizations, now)
		}
		work.State = "authorizing"
		return w.applyOrder(work, order, now)
	}
	if allAuthorizationsValid(work.Authorizations) {
		work.State = "authorizing"
		return w.applyOrder(work, order, now)
	}
	_, err = advanceAuthorizationSet(ctx, client, work.Authorizations, now, w.config.PollInterval,
		func(*controlstate.ACMEAuthorizationWork) error { return w.config.DNSChallenges.Present(ctx, work.ID) },
		func(*controlstate.ACMEAuthorizationWork) (bool, error) {
			return w.config.DNSChallenges.Verify(ctx, work.ID)
		})
	work.State = infrastructureAuthorizationStage(work.Authorizations)
	work.AvailableAt = nextAuthorizationAt(work.Authorizations, now)
	return err
}

func (w *InfrastructureWorker) finalize(ctx context.Context, client acmeAPI, work *controlstate.InfrastructureCertificateOrderWork, now time.Time) error {
	order, err := client.GetOrder(ctx, work.OrderURL)
	if err != nil {
		return err
	}
	if err := validateInfrastructureOrder(order, *work); err != nil {
		return err
	}
	switch order.Status {
	case "pending":
		work.State = "authorizing"
		work.AvailableAt = now
		return nil
	case "ready":
		work.FinalizeURL = order.Finalize
		finalization, err := work.Finalization()
		if err != nil {
			return terminalf("infrastructure finalization payload is incomplete")
		}
		order, err = client.FinalizeOrder(ctx, finalization.OrderURL, finalization.FinalizeURL, finalization.CSRDER)
		if err != nil {
			return err
		}
		return w.applyOrder(work, order, now)
	case "processing", "valid", "invalid":
		return w.applyOrder(work, order, now)
	default:
		return fmt.Errorf("certificates: unknown infrastructure order status %q", order.Status)
	}
}

func (w *InfrastructureWorker) collect(ctx context.Context, client acmeAPI, work *controlstate.InfrastructureCertificateOrderWork, now time.Time) error {
	order, err := client.GetOrder(ctx, work.OrderURL)
	if err != nil {
		return err
	}
	if err := validateInfrastructureOrder(order, *work); err != nil {
		return err
	}
	switch order.Status {
	case "pending":
		work.State = "authorizing"
		work.AvailableAt = now
	case "ready":
		work.State = "ready_to_finalize"
		work.AvailableAt = now
	case "processing":
		work.AvailableAt = pollAt(now, w.config.PollInterval, order.RetryAfter)
	case "invalid":
		return terminalf("ACME order became invalid")
	case "valid":
		if order.Certificate == "" {
			return terminalf("valid infrastructure order has no certificate URL")
		}
		certificatePEM, err := client.DownloadCertificate(ctx, order.Certificate)
		if err != nil {
			return err
		}
		if err := work.RecordIssuedCertificate(certificatePEM, now); err != nil {
			return terminalf("issued certificate is invalid: %v", err)
		}
		work.CertificateURL = order.Certificate
	default:
		return fmt.Errorf("certificates: unknown infrastructure order status %q", order.Status)
	}
	return nil
}

func (w *InfrastructureWorker) applyOrder(work *controlstate.InfrastructureCertificateOrderWork, order acme.Order, now time.Time) error {
	if err := validateInfrastructureOrder(order, *work); err != nil {
		return err
	}
	if work.State != controlstate.RelayCertificatePending && work.State != controlstate.RelayCertificateAuthorizing && work.State != controlstate.RelayCertificateReadyToFinalize {
		return terminalf("cannot apply ACME order status in state %q", work.State)
	}
	stage, availableAt, err := acmeOrderProgress(order.Status, now, order.RetryAfter, w.config.PollInterval)
	if err != nil {
		return err
	}
	work.OrderURL, work.FinalizeURL, work.CertificateURL = order.URL, order.Finalize, order.Certificate
	if order.Status == "ready" && len(work.Authorizations) == 0 {
		// cached-valid authorizations still need complete identity validation.
		work.State, work.AvailableAt = "authorizing", now
		return nil
	}
	work.State, work.AvailableAt = controlstate.RelayCertificateOrderState(stage), availableAt
	return nil
}

func (w *InfrastructureWorker) applyFailure(work *controlstate.InfrastructureCertificateOrderWork, operationErr error, now time.Time) {
	work.AvailableAt = now.Add(5 * time.Second)
	if work.State == "failed_cleaning" {
		if work.LastError == "" {
			work.LastError = storedFailureReason(operationErr)
		}
		return
	}
	work.LastError = storedFailureReason(operationErr)
	var acmeError *acme.Error
	if errors.As(operationErr, &acmeError) && !acmeError.RetryAfter.IsZero() {
		work.AvailableAt = acmeError.RetryAfter
	}
	if isTerminal(operationErr) {
		if work.ChallengeURL != "" {
			work.State = "failed_cleaning"
			work.AvailableAt = now
		} else {
			work.State = "failed"
			work.AvailableAt = now.Add(w.config.FailedRetryInterval)
		}
	}
}

func validateInfrastructureOrder(order acme.Order, work controlstate.InfrastructureCertificateOrderWork) error {
	names, err := work.Identifiers()
	if err != nil || order.URL == "" || order.Status == "" || order.Finalize == "" || len(order.Identifiers) != len(names) {
		return terminalf("ACME order identity does not match the infrastructure certificate")
	}
	actual := make([]string, 0, len(order.Identifiers))
	for _, identifier := range order.Identifiers {
		if identifier.Type != "dns" {
			return terminalf("ACME order identity does not match the infrastructure certificate")
		}
		actual = append(actual, identifier.Value)
	}
	slices.Sort(actual)
	if !slices.Equal(actual, names) {
		return terminalf("ACME order identity does not match the infrastructure certificate")
	}
	return nil
}

func validateInfrastructureCertificate(certificatePEM, csrDER []byte, hostname string, now time.Time) (time.Time, time.Time, error) {
	names, err := (controlstate.InfrastructureCertificateOrderWork{TLSServerName: hostname, CSRDER: csrDER}).Identifiers()
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	leaf, err := certificateidentity.ValidateIssuedCertificate(certificatePEM, csrDER, names, now)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	if leaf.VerifyHostname(hostname) != nil {
		return time.Time{}, time.Time{}, errors.New("certificate identity is invalid")
	}
	return leaf.NotBefore.UTC(), leaf.NotAfter.UTC(), nil
}

func validText(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value
}
