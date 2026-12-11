package invocation

import (
	"context"
	"errors"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/failure"
	targetplan "github.com/madebyentropy/tnl/internal/publisher/target"
	"github.com/madebyentropy/tnl/internal/transport/targettransport"
)

func selectedTargetSecurity(flags PublicOptions) config.TargetSecurity {
	return applyTargetSecurity(flags, config.TargetSecurity{})
}

func applyTargetSecurity(flags PublicOptions, security config.TargetSecurity) config.TargetSecurity {
	if flags.Service != "" {
		security = config.ServiceTargetSecurity(flags.Project.Config.Services[flags.Service])
	}
	if flags.AllowPlaintextTarget != nil {
		security.AllowPlaintext = *flags.AllowPlaintextTarget
	}
	if flags.AllowClassicalTargetTLS != nil {
		security.AllowClassicalTLS = *flags.AllowClassicalTargetTLS
	}
	return security
}

func targetSecuritySelected(flags PublicOptions) bool {
	return flags.Service != "" || flags.AllowPlaintextTarget != nil || flags.AllowClassicalTargetTLS != nil
}

// validate local input and connectivity before creating state or enrolling.
// an existing identity may need to read an approved exception before completing
// negotiation. this defers only policy discovery, never target application bytes;
// the final preflight must use the exact saved policy before publication.
func preflightBeforeTargetPolicy(ctx context.Context, plan targetplan.TargetPlan, flags PublicOptions, mayReadSavedPolicy bool) error {
	err := targetplan.PreflightPrivate(ctx, plan)
	if err == nil || !mayReadSavedPolicy || targetSecuritySelected(flags) || ctx.Err() != nil {
		return err
	}
	reason, _ := failure.ReasonOf(err)
	if errors.Is(err, targettransport.ErrTargetPlaintext) ||
		reason == failure.TargetUnavailable && errors.Is(err, targettransport.ErrTargetTLS) {
		return nil
	}
	return err
}
