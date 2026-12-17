package state

import (
	"context"
	"time"
)

// selection authenticates only the workload credential, never a human session.
// the selected run still needs a signed, source-bound connector peer pair.
func (d *Database) SelectWorkloadServiceRun(ctx context.Context, credential, service string, now time.Time) (ServiceSelection, error) {
	clock := newAuthorizationClock(now)
	auth, err := d.CheckWorkloadService(ctx, credential, service, now)
	if err != nil {
		return ServiceSelection{}, err
	}
	return d.selectVisitorServiceRun(ctx, service, auth.Subject, clock.current(), auth.ValidUntil, "")
}
