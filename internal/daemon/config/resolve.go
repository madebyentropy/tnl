package config

import (
	"errors"
	"net"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
)

func Resolve(config Config) (Config, error) {
	if config.IngressPeerLimit == 0 {
		config.IngressPeerLimit = trafficlimits.DefaultIngressPeerLimit
	}
	if config.IngressRelayConnectionLimit == 0 {
		config.IngressRelayConnectionLimit = trafficlimits.DefaultIngressRelayConnectionLimit
	}
	var err error
	config.PathSelection, err = pathselection.Resolve(config.PathSelection, "", "")
	if err != nil {
		return Config{}, err
	}
	if config.PublisherConnectionStreamLimit < -1 {
		return Config{}, errors.New("publisher connection stream limit must be positive or -1")
	}
	config.resolveCapacities(processResources())
	switch config.Role {
	case RoleStandalone:
		setControlDefaults(&config)
		if config.IngressListen == "" {
			config.IngressListen = ":443"
		}
		if config.RelayTCPListen == "" {
			config.RelayTCPListen = ":443"
		}
		if config.RelayUDPListen == "" {
			config.RelayUDPListen = ":443"
		}
	case RoleControl:
		setControlDefaults(&config)
	case RoleIngress:
		if config.IngressListen == "" {
			config.IngressListen = ":443"
		}
	case RoleRelay:
		if config.RelayTCPListen == "" {
			config.RelayTCPListen = ":443"
		}
		if config.RelayUDPListen == "" {
			config.RelayUDPListen = ":443"
		}
		if config.InternalRelayListen == "" && config.InternalRelayAddress != "" {
			_, port, err := net.SplitHostPort(config.InternalRelayAddress)
			if err == nil {
				config.InternalRelayListen = net.JoinHostPort("", port)
			}
		}
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func setControlDefaults(config *Config) {
	if config.ControlListen == "" {
		config.ControlListen = "127.0.0.1:8080"
	}
	if config.PrivateControlListen == "" {
		config.PrivateControlListen = ":9443"
	}
	if config.ACMEDirectoryURL == "" {
		config.ACMEDirectoryURL = defaultACMEDirectoryURL
	}
}
