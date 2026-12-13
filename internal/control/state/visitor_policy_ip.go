package state

import (
	"net/netip"

	"github.com/madebyentropy/tnl/internal/policy/ippolicy"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// serviceIPPolicy projects the same saved allowlist for ingress and publishers.
// each caller still owns its authority snapshot and permission deadline.
func (d *Database) serviceIPPolicy(serviceID string, prefixes []string) (*controlv1.VisitorPolicyIP, error) {
	if len(prefixes) == 0 {
		return nil, nil
	}
	key, err := d.storageKey.IPPolicyKey(d.storageKey.CurrentID(), "visitor-policy:service:"+serviceID)
	if err != nil {
		return nil, err
	}
	policy := &controlv1.VisitorPolicyIP{Key: key[:], Prefixes: make([]controlv1.HashedIPPrefix, 0, len(prefixes))}
	for _, raw := range prefixes {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, err
		}
		hashed, err := ippolicy.Hash(key, prefix)
		if err != nil {
			return nil, err
		}
		policy.Prefixes = append(policy.Prefixes, controlv1.HashedIPPrefix{
			Family: controlv1.HashedIPPrefixFamily(hashed.Family), PrefixLength: hashed.Bits, Digest: hashed.Digest,
		})
	}
	return policy, nil
}
