package invocation

import "github.com/madebyentropy/tnl/internal/config"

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
