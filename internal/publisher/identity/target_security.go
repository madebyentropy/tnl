package identity

import (
	"github.com/madebyentropy/tnl/internal/config"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TargetSecurity(value *controlv1.TargetSecurity) config.TargetSecurity {
	if value == nil {
		return config.TargetSecurity{}
	}
	return config.TargetSecurity{AllowPlaintext: value.AllowPlaintext, AllowClassicalTLS: value.AllowClassicalTls}
}

func TargetSecurityDeclaration(value config.TargetSecurity) *controlv1.TargetSecurity {
	if value == (config.TargetSecurity{}) {
		return nil
	}
	return &controlv1.TargetSecurity{AllowPlaintext: value.AllowPlaintext, AllowClassicalTls: value.AllowClassicalTLS}
}
