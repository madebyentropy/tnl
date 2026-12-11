package public

import (
	"github.com/madebyentropy/tnl/internal/config"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func targetSecurityInput(value *controlv1.TargetSecurity) config.TargetSecurity {
	if value == nil {
		return config.TargetSecurity{}
	}
	return config.TargetSecurity{AllowPlaintext: value.AllowPlaintext, AllowClassicalTLS: value.AllowClassicalTls}
}
