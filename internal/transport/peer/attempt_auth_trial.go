//go:build tnlprooftest && (!js || !wasm)

package peer

import (
	"flag"
	"testing"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

var shortProof = flag.Bool("tnl-direct-proof-trial", false, "use the short attempt proof on both ends of a closed test fixture")

func attemptAuth(key [32]byte) tunnelv1.ConnectorPeerDirectAuth {
	if testing.Testing() && *shortProof {
		return tunnelv1.NewDirectProofTrial(key)
	}
	return tunnelv1.NewConnectorPeerDirectAuth(key)
}
