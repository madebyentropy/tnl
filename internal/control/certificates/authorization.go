package certificates

import (
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/madebyentropy/tnl/internal/control/certificates/acme"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/security/certificateidentity"
)

// discoverAuthorizations stores a complete set only after every CA identity is checked.
func (w *ServiceWorker) discoverAuthorizations(ctx context.Context, client acmeAPI, work *controlstate.ACMEOrderWork, order acme.Order, now time.Time) error {
	authorizations, err := discoverAuthorizations(ctx, client, work.CertificateIdentifiers, work.ChallengeMethod, order, now)
	if err != nil {
		return err
	}
	work.Authorizations = authorizations
	if allAuthorizationsValid(authorizations) {
		work.State = "ready_to_finalize"
	}
	work.AvailableAt = pollAt(now, w.config.PollInterval, order.RetryAfter)
	return nil
}

// the caller supplies its approved identifiers and owns the durable order save.
func discoverAuthorizations(ctx context.Context, client acmeAPI, identifiers []string, method certificateidentity.ChallengeMethod, order acme.Order, now time.Time) ([]controlstate.ACMEAuthorizationWork, error) {
	expected := make(map[string]struct{}, len(identifiers))
	for _, identifier := range identifiers {
		expected[identifier] = struct{}{}
	}
	seen := make(map[string]struct{}, len(order.Authorizations))
	authorizations := make([]controlstate.ACMEAuthorizationWork, 0, len(order.Authorizations))
	for _, authorizationURL := range order.Authorizations {
		authorization, err := client.GetAuthorization(ctx, authorizationURL)
		if err != nil {
			return nil, err
		}
		if authorizationURL == "" || authorization.URL != authorizationURL || authorization.Identifier.Type != "dns" {
			return nil, terminalf("order authorization identity does not match")
		}
		identifier := authorizationIdentifier(authorization)
		if _, exists := expected[identifier]; !exists {
			return nil, terminalf("order authorization identifier is not in the certificate plan")
		}
		if _, exists := seen[identifier]; exists {
			return nil, terminalf("order repeats authorization identifier")
		}
		value, err := authorizationWork(client, authorization, method, order.Expires, now)
		if err != nil {
			return nil, err
		}
		seen[value.Identifier] = struct{}{}
		authorizations = append(authorizations, value)
	}
	if len(authorizations) != len(expected) || !sameAuthorizationURLs(order.Authorizations, authorizations) {
		return nil, terminalf("pending order authorizations do not match the certificate plan")
	}
	return authorizations, nil
}

func validateActiveAuthorizations(authorizations []controlstate.ACMEAuthorizationWork) error {
	for _, authorization := range authorizations {
		switch authorization.State {
		case "presenting", "presented", "validating", "valid", "complete":
		case "failed", "canceled", "cleaning":
			return terminalf("authorization for %q is in state %q", authorization.Identifier, authorization.State)
		default:
			return terminalf("unknown persisted authorization state %q", authorization.State)
		}
	}
	return nil
}

// advanceAuthorizations performs at most one action per claim. present every
// challenge before checking any presented one so shared DNS names are complete.
func (w *ServiceWorker) advanceAuthorizations(ctx context.Context, client acmeAPI, work *controlstate.ACMEOrderWork, now time.Time) (bool, error) {
	handled, err := advanceAuthorizationSet(ctx, client, work.Authorizations, now, w.config.PollInterval,
		func(authorization *controlstate.ACMEAuthorizationWork) error {
			return w.presentSubject(ctx, work, authorization.ID)
		},
		func(authorization *controlstate.ACMEAuthorizationWork) (bool, error) {
			return w.verifySubject(ctx, work, authorization.ID)
		})
	work.AvailableAt = nextAuthorizationAt(work.Authorizations, now)
	return handled, err
}

// advanceAuthorizationSet owns phase ordering and per-authorization progress,
// not authorization authority, DNS subject selection, or order persistence.
func advanceAuthorizationSet(ctx context.Context, client acmeAPI, authorizations []controlstate.ACMEAuthorizationWork, now time.Time, interval time.Duration,
	present func(*controlstate.ACMEAuthorizationWork) error,
	verify func(*controlstate.ACMEAuthorizationWork) (bool, error),
) (bool, error) {
	for _, phase := range []controlstate.ACMEAuthorizationState{
		controlstate.ACMEAuthorizationPresenting, controlstate.ACMEAuthorizationPresented, controlstate.ACMEAuthorizationValidating,
	} {
		waitingPresentation := false
		for index := range authorizations {
			authorization := &authorizations[index]
			if authorization.State != phase {
				continue
			}
			if phase == controlstate.ACMEAuthorizationPresenting {
				waitingPresentation = true
			}
			if authorization.AvailableAt.After(now) {
				continue
			}
			var err error
			switch phase {
			case controlstate.ACMEAuthorizationPresenting:
				if _, err := authorization.Challenge(); err != nil {
					return true, terminalf("authorization challenge payload is incomplete")
				}
				err = present(authorization)
				if err == nil {
					authorization.State = controlstate.ACMEAuthorizationPresented
					authorization.Attempts++
					authorization.PresentedAt = timePointer(now)
					authorization.AvailableAt = now.Add(interval)
				}
			case controlstate.ACMEAuthorizationPresented:
				err = acceptAuthorization(ctx, client, authorization, now, interval, verify)
			case controlstate.ACMEAuthorizationValidating:
				err = pollAuthorization(ctx, client, authorization, now, interval)
			}
			if err != nil {
				return true, err
			}
			return true, nil
		}
		if waitingPresentation {
			return false, nil // a future presentation is still a barrier to acceptance.
		}
	}
	return false, nil
}

func acceptAuthorization(ctx context.Context, client acmeAPI, authorization *controlstate.ACMEAuthorizationWork, now time.Time, interval time.Duration,
	verify func(*controlstate.ACMEAuthorizationWork) (bool, error),
) error {
	challenge, err := authorization.Challenge()
	if err != nil {
		return terminalf("authorization challenge payload is incomplete")
	}
	if challenge.Method == certificateidentity.ChallengeDNS01 {
		verified, err := verify(authorization)
		if err != nil {
			return err
		}
		if !verified {
			authorization.AvailableAt = now.Add(interval)
			return nil
		}
	}
	retryAfter, err := client.AcceptChallenge(ctx, challenge.ChallengeURL)
	if err != nil {
		return err
	}
	authorization.State = controlstate.ACMEAuthorizationValidating
	authorization.Attempts++
	authorization.AvailableAt = pollAt(now, interval, retryAfter)
	return nil
}

func pollAuthorization(ctx context.Context, client acmeAPI, authorization *controlstate.ACMEAuthorizationWork, now time.Time, interval time.Duration) error {
	challenge, err := authorization.Challenge()
	if err != nil {
		return terminalf("authorization challenge payload is incomplete")
	}
	remote, err := client.GetAuthorization(ctx, challenge.AuthorizationURL)
	if err != nil {
		return err
	}
	if remote.URL != challenge.AuthorizationURL || remote.Identifier.Type != "dns" ||
		authorizationIdentifier(remote) != authorization.Identifier {
		return terminalf("authorization identity changed for %q", authorization.Identifier)
	}
	switch remote.Status {
	case "pending", "processing":
		authorization.AvailableAt = pollAt(now, interval, remote.RetryAfter)
	case "valid":
		if remote.Expires != nil && !remote.Expires.After(now) {
			return terminalf("authorization for %q expired", authorization.Identifier)
		}
		authorization.State = controlstate.ACMEAuthorizationValid
		authorization.ValidatedAt = timePointer(now)
		authorization.AvailableAt = now
	case "invalid", "deactivated", "expired", "revoked":
		authorization.State = controlstate.ACMEAuthorizationFailed
		return rejectedAuthorization(remote, authorization.ChallengeURL)
	default:
		return &authorizationStatusUnknown{}
	}
	return nil
}

func nextAuthorizationAt(authorizations []controlstate.ACMEAuthorizationWork, now time.Time) time.Time {
	var next time.Time
	presenting := slices.ContainsFunc(authorizations, func(a controlstate.ACMEAuthorizationWork) bool {
		return a.State == controlstate.ACMEAuthorizationPresenting
	})
	for _, authorization := range authorizations {
		if presenting && authorization.State != controlstate.ACMEAuthorizationPresenting {
			continue
		}
		if authorization.State == controlstate.ACMEAuthorizationValid || authorization.State == controlstate.ACMEAuthorizationComplete {
			continue
		}
		if next.IsZero() || authorization.AvailableAt.Before(next) {
			next = authorization.AvailableAt
		}
	}
	if next.IsZero() || next.Before(now) {
		return now
	}
	return next
}

// an order can become invalid before the next authorization poll. fetch the
// failed challenge while the original order is still available, so replacement
// issuance retains the CA's reason rather than only "order became invalid".
func (w *ServiceWorker) invalidOrder(ctx context.Context, client acmeAPI, work *controlstate.ACMEOrderWork) error {
	return invalidOrder(ctx, client, work.Authorizations)
}

func invalidOrder(ctx context.Context, client acmeAPI, authorizations []controlstate.ACMEAuthorizationWork) error {
	for _, authorization := range authorizations {
		if authorization.AuthorizationURL == "" || authorization.ChallengeURL == "" {
			continue
		}
		remote, err := client.GetAuthorization(ctx, authorization.AuthorizationURL)
		if err != nil || remote.URL != authorization.AuthorizationURL ||
			remote.Identifier.Type != "dns" || authorizationIdentifier(remote) != authorization.Identifier {
			continue
		}
		if remote.Status == "invalid" || remote.Status == "deactivated" || remote.Status == "expired" || remote.Status == "revoked" {
			return rejectedAuthorization(remote, authorization.ChallengeURL)
		}
	}
	return terminalf("ACME order became invalid")
}

func authorizationWork(
	client acmeAPI,
	authorization acme.Authorization,
	challengeMethod certificateidentity.ChallengeMethod,
	orderExpires *time.Time,
	now time.Time,
) (controlstate.ACMEAuthorizationWork, error) {
	result := controlstate.ACMEAuthorizationWork{
		Identifier: authorizationIdentifier(authorization), AuthorizationURL: authorization.URL,
		AvailableAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if authorization.Status == "valid" && authorization.Expires == nil {
		return result, terminalf("valid authorization for %q has no expiry", result.Identifier)
	}
	expiresAt := authorization.Expires
	if expiresAt == nil {
		expiresAt = orderExpires
	}
	if expiresAt == nil {
		fallback := now.Add(5 * time.Minute)
		expiresAt = &fallback
	}
	result.ExpiresAt = timePointer(expiresAt.UTC())
	if !expiresAt.After(now) {
		return result, terminalf("authorization for %q expired", result.Identifier)
	}
	switch authorization.Status {
	case "valid":
		// reused authorizations need no new challenge, even if an old method is returned.
		result.State = controlstate.ACMEAuthorizationComplete
		result.ValidatedAt = timePointer(now)
		result.CleanupCompletedAt = timePointer(now)
		return result, nil
	case "pending":
	case "invalid", "deactivated", "expired", "revoked":
		return result, terminalf("authorization for %q is %q", result.Identifier, authorization.Status)
	default:
		return result, &authorizationStatusUnknown{}
	}
	for _, challenge := range authorization.Challenges {
		if challenge.Type != string(challengeMethod) {
			continue
		}
		if challenge.URL == "" || challenge.Token == "" {
			return result, terminalf("authorization for %q has an incomplete %s challenge", result.Identifier, challengeMethod)
		}
		keyAuthorization, err := client.KeyAuthorization(challenge.Token)
		if err != nil {
			return result, err
		}
		result.ChallengeType = challengeMethod
		result.ChallengeURL = challenge.URL
		result.ChallengeToken = challenge.Token
		result.ChallengeDigest = sha256.Sum256([]byte(keyAuthorization))
		break
	}
	if result.ChallengeType == "" {
		return result, terminalf("authorization for %q has no %s challenge", result.Identifier, challengeMethod)
	}
	result.State = controlstate.ACMEAuthorizationPresenting
	return result, nil
}

func authorizationIdentifier(authorization acme.Authorization) string {
	if authorization.Wildcard {
		return "*." + authorization.Identifier.Value
	}
	return authorization.Identifier.Value
}

func allAuthorizationsValid(authorizations []controlstate.ACMEAuthorizationWork) bool {
	return len(authorizations) != 0 && !slices.ContainsFunc(authorizations, func(value controlstate.ACMEAuthorizationWork) bool {
		return value.State != controlstate.ACMEAuthorizationValid && value.State != controlstate.ACMEAuthorizationComplete
	})
}

func markAuthorizationsValid(authorizations []controlstate.ACMEAuthorizationWork, now time.Time) {
	for index := range authorizations {
		if authorizations[index].State == controlstate.ACMEAuthorizationComplete || authorizations[index].State == controlstate.ACMEAuthorizationCanceled {
			continue
		}
		authorizations[index].State = controlstate.ACMEAuthorizationValid
		if authorizations[index].ValidatedAt == nil {
			authorizations[index].ValidatedAt = timePointer(now)
		}
		authorizations[index].AvailableAt = now
	}
}

func sameAuthorizationURLs(urls []string, authorizations []controlstate.ACMEAuthorizationWork) bool {
	expected := slices.Clone(urls)
	actual := make([]string, len(authorizations))
	for index := range authorizations {
		actual[index] = authorizations[index].AuthorizationURL
	}
	slices.Sort(expected)
	slices.Sort(actual)
	return slices.Equal(expected, actual) && len(slices.Compact(expected)) == len(urls)
}

func timePointer(value time.Time) *time.Time {
	return &value
}
