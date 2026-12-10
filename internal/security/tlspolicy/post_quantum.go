// package tlspolicy owns TLS key-agreement requirements shared by native
// transports and publisher visitor TLS. it depends only on crypto/tls, not on
// transport sessions, publisher lifetimes, or server composition.
package tlspolicy

import "crypto/tls"

// RequirePostQuantum returns an independent TLS 1.3 configuration that accepts
// only hybrid X25519 + ML-KEM-768 key agreement. dynamic server configurations
// receive the same requirement; neither caller settings nor Go debug defaults
// can silently enable a classical-only fallback. TLS 1.3 resumption still uses
// the required hybrid key exchange; caller-owned session settings are preserved.
func RequirePostQuantum(config *tls.Config) *tls.Config {
	return withKeyAgreement(config, false)
}

// AllowClassicalTLS permits classical key agreement as an explicit compatibility
// exception. hybrid remains preferred; TLS 1.3, fresh keys, and caller-supplied
// certificate and hostname verification are preserved.
func AllowClassicalTLS(config *tls.Config) *tls.Config {
	return withKeyAgreement(config, true)
}

func withKeyAgreement(config *tls.Config, allowClassical bool) *tls.Config {
	if config == nil {
		config = &tls.Config{}
	}
	result := config.Clone()
	configureKeyAgreement(result, allowClassical)
	return result
}

// ConfigurePostQuantum applies the policy to an unused, exclusively owned
// configuration. drivers that associate certificate loaders with a TLS config's
// pointer use this form; shared configurations must use RequirePostQuantum.
func ConfigurePostQuantum(config *tls.Config) {
	configureKeyAgreement(config, false)
}

// ConfigureAllowClassicalTLS applies the explicit compatibility policy to an
// unused, exclusively owned configuration without replacing its identity.
func ConfigureAllowClassicalTLS(config *tls.Config) {
	configureKeyAgreement(config, true)
}

func configureKeyAgreement(config *tls.Config, allowClassical bool) {
	config.MinVersion = tls.VersionTLS13
	config.MaxVersion = tls.VersionTLS13
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	if allowClassical {
		config.CurvePreferences = append(config.CurvePreferences, tls.X25519, tls.CurveP256, tls.CurveP384)
	}
	if selectConfig := config.GetConfigForClient; selectConfig != nil {
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			selected, err := selectConfig(hello)
			if selected == nil || err != nil {
				return nil, err
			}
			return withKeyAgreement(selected, allowClassical), nil
		}
	}
}
