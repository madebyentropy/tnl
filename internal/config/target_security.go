package config

// TargetSecurity contains explicit publisher-to-target compatibility exceptions.
// zero requires verified hybrid TLS except for machine-local plaintext peers.
// neither exception disables certificate or hostname verification on TLS.
type TargetSecurity struct {
	AllowPlaintext    bool `json:"allow_plaintext,omitempty" yaml:"allow_plaintext,omitempty" jsonschema_description:"Explicitly allow plaintext to a non-loopback target. This does not permit classical TLS or change visitor TLS."`
	AllowClassicalTLS bool `json:"allow_classical_tls,omitempty" yaml:"allow_classical_tls,omitempty" jsonschema_description:"Explicitly allow classical target TLS while keeping certificate and hostname verification. This does not permit plaintext or change visitor TLS."`
}

func ServiceTargetSecurity(service Service) TargetSecurity {
	if service.Target == nil || service.Target.TLS == nil {
		return TargetSecurity{}
	}
	tls := service.Target.TLS
	return TargetSecurity{AllowPlaintext: tls.Disabled, AllowClassicalTLS: tls.AllowClassical}
}
