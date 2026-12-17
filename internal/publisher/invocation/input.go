package invocation

import (
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/serviceendpoint"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func privatePublishProtocol(value string) (controlv1.ServiceProtocol, error) {
	if value == "" {
		value = "http"
	}
	protocol := controlv1.ServiceProtocol(value)
	if !protocol.Valid() {
		return "", publisherCLIError("private protocol must be http, tcp, mysql, or postgres")
	}
	return protocol, nil
}

func randomIdempotencyKey() (string, error) { return opaqueid.New(opaqueid.IdempotencyPrefix) }

func validateProfileService(service controlv1.Service) error {
	if !opaqueid.Valid(service.Id, opaqueid.ServicePrefix) || !config.ProtocolName(service.Protocol).Valid() || service.Endpoint == nil || !service.Enabled {
		return publisherCLIError("service has no managed TLS endpoint; refresh its applied configuration")
	}
	endpoint := service.Endpoint
	if !serviceendpoint.Valid(string(service.Protocol), endpoint.Hostname, endpoint.Port, endpoint.Public) {
		return publisherCLIError("service returned an invalid managed TLS endpoint")
	}
	return nil
}
