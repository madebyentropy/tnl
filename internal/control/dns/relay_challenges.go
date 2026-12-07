package dns

import (
	"context"
	"errors"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

type RelayChallengeStore interface {
	infrastructureChallengeStore
	GetRelayDNSChallengeContext(context.Context, string) (controlstate.RelayDNSChallengeContext, error)
}

func NewRelayChallengeManager(store RelayChallengeStore, provider ChallengeProvider, verifier ChallengeVerifier, domain, zone string) (*InfrastructureChallengeManager, error) {
	if store == nil {
		return nil, errors.New("dnscontroller: relay challenge store is required")
	}
	return newInfrastructureChallengeManager("relay_challenge", store, store.GetRelayDNSChallengeContext, provider, verifier, domain, zone)
}
