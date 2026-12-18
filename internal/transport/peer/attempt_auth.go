//go:build !tnlprooftest && (!js || !wasm)

package peer

import "github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"

func attemptAuth(key [32]byte) tunnelv1.ConnectorPeerDirectAuth {
	return tunnelv1.NewConnectorPeerDirectAuth(key)
}
