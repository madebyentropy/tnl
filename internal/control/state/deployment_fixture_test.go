package state

import "context"

// older writers saved unassigned deployments. only the state fixtures for
// those databases can still write them. current pushes use PushEnvironment.
func (d *Database) ApplyProjectConfiguration(ctx context.Context, r ApplyProjectConfigurationRequest) (AppliedProjectConfiguration, error) {
	if r.Deployment == "local" || r.Via != "" {
		return d.PushEnvironment(ctx, r)
	}
	clock := newAuthorizationClock(r.Now)
	return retryWorkloadPolicyApply(ctx, func() (AppliedProjectConfiguration, error) {
		return d.applyProjectConfigurationAttempt(ctx, r, clock)
	})
}
