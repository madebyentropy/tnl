package config

import (
	"errors"
	"strings"

	"github.com/madebyentropy/tnl/internal/naming"
)

func (c Config) validateIngressRTT() error {
	if len(c.IngressEntrypoints) > 16 {
		return errors.New("at most 16 ingress RTT entrypoints may be advertised")
	}
	if len(c.IngressEntrypoints) != 0 && !c.Role.RunsControl() {
		return errors.New("only control advertises ingress entrypoints")
	}
	hosts := map[string]bool{}
	for origin, pool := range c.IngressEntrypoints {
		u, err := naming.ParseInfrastructureOrigin(origin)
		if err != nil {
			return err
		}
		if !validProcessID(pool) || hosts[u.Hostname()] || u.Hostname() == c.ServerHostname() || u.Hostname() == c.StandaloneRelayHostname() {
			return errors.New("ingress RTT entrypoints need distinct infrastructure hostnames and canonical pool IDs")
		}
		if c.Route53ServerZoneID != "" && (c.ServerDomain == "" || !strings.HasSuffix(u.Hostname(), "."+c.ServerDomain)) {
			return errors.New("managed ingress RTT certificates must be beneath the server domain")
		}
		hosts[u.Hostname()] = true
	}
	if (c.IngressTLSCertificateFile == "") != (c.IngressTLSPrivateKeyFile == "") {
		return errors.New("ingress TLS certificate and key must be configured together")
	}
	if c.IngressRTTURL == "" {
		if c.IngressTLSCertificateFile != "" {
			return errors.New("ingress TLS override requires an ingress RTT URL")
		}
		return nil
	}
	u, err := naming.ParseInfrastructureOrigin(c.IngressRTTURL)
	if err != nil {
		return err
	}
	if !c.Role.RunsIngress() || c.IngressRTTConnectionLimit <= 0 || c.IngressRTTSourceConnectionLimit <= 0 {
		return errors.New("ingress RTT requires an ingress role and positive probe capacities")
	}
	if u.Hostname() == c.ControlHostname || u.Hostname() == c.ServerHostname() || u.Hostname() == c.StandaloneRelayHostname() {
		return errors.New("ingress RTT hostname must be distinct from control and relay")
	}
	if c.Role == RoleStandalone && c.IngressEntrypoints[c.IngressRTTURL] != string(c.IngressPoolID) {
		return errors.New("standalone ingress RTT URL must be advertised for its ingress pool")
	}
	return nil
}
