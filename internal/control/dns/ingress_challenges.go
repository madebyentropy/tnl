package dns

import (
	"context"
	"errors"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

type IngressChallengeStore interface {
	infrastructureChallengeStore
	GetIngressDNSChallengeContext(context.Context, string) (controlstate.RelayDNSChallengeContext, error)
}

func NewIngressChallengeManager(store IngressChallengeStore, provider ChallengeProvider, verifier ChallengeVerifier, domain, zone string) (*InfrastructureChallengeManager, error) {
	if store == nil {
		return nil, errors.New("dnscontroller: ingress challenge store is required")
	}
	return newInfrastructureChallengeManager("ingress_challenge", store, store.GetIngressDNSChallengeContext, provider, verifier, domain, zone)
}
