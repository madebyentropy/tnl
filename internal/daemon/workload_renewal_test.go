package daemon

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
)

type fixtureWorkloadRenewer struct {
	session authorityv1.WorkloadSession
	renew   func(context.Context) (authorityv1.WorkloadSession, error)
}

func (r *fixtureWorkloadRenewer) Session() (authorityv1.WorkloadSession, error) {
	return r.session, nil
}
func (r *fixtureWorkloadRenewer) Renew(ctx context.Context) (authorityv1.WorkloadSession, error) {
	return r.renew(ctx)
}

func TestRuntimeWorkloadRenewalRetriesOnlyTransientFailuresWithinAuthority(t *testing.T) {
	for _, mode := range []string{"recover", "lease expiry", "hard expiry", "denied", "joined cancellation", "changed expiry"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := time.Now()
				hard := now.Add(8 * time.Second)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				client := &fixtureWorkloadRenewer{session: authorityv1.WorkloadSession{
					LeaseExpiresAt: now.Add(5 * time.Second), RenewAfter: now.Add(time.Second),
					ExpiresAt: &hard,
				}}
				if mode == "hard expiry" {
					hard = now.Add(2 * time.Second)
				}
				calls := 0
				denied := errors.New("authority denied")
				client.renew = func(call context.Context) (authorityv1.WorkloadSession, error) {
					calls++
					until, ok := call.Deadline()
					wantDeadline := client.session.LeaseExpiresAt
					if hard.Before(wantDeadline) {
						wantDeadline = hard
					}
					if !ok || !until.Equal(wantDeadline) || !time.Now().Before(until) {
						t.Fatal("renewal escaped its saved authority deadline")
					}
					switch mode {
					case "denied":
						return authorityv1.WorkloadSession{}, denied
					case "joined cancellation":
						cancel()
						return authorityv1.WorkloadSession{}, errors.Join(context.Canceled, denied)
					case "changed expiry":
						changed := client.session
						changed.ExpiresAt = new(hard.Add(time.Second))
						return changed, nil
					case "recover":
						if calls == 2 {
							if !time.Now().Equal(now.Add(3 * time.Second)) {
								t.Fatal("transient retry did not back off")
							}
							client.session.RenewalSequence++
							cancel()
							return client.session, nil
						}
					}
					return authorityv1.WorkloadSession{}, errors.Join(clientauthority.ErrUnavailable, io.EOF)
				}
				err := maintainRuntimeWorkload(ctx, client, &hard)
				switch mode {
				case "recover":
					if err != nil || calls != 2 || client.session.RenewalSequence != 1 {
						t.Fatal("transient renewal did not recover on the same client", calls, err)
					}
				case "lease expiry":
					if err == nil || calls != 2 || !time.Now().Equal(client.session.LeaseExpiresAt) {
						t.Fatal("transient failures bought authority beyond the lease", calls, err)
					}
				case "hard expiry":
					if err != nil || calls != 1 || !time.Now().Equal(hard) {
						t.Fatal("retry escaped the fixed hard deadline", calls, err)
					}
				case "denied", "joined cancellation":
					if !errors.Is(err, denied) || calls != 1 {
						t.Fatal("independent authority failure was discarded or retried", calls, err)
					}
				case "changed expiry":
					if err == nil || calls != 1 {
						t.Fatal("renewal changed the fixed expiry", calls, err)
					}
				}
			})
		})
	}
}
