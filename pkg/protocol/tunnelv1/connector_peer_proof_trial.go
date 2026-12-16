//go:build tnlprooftest

package tunnelv1

import (
	"crypto/hmac"
	"crypto/sha256"
	"sync"
	"testing"
)

// NewDirectProofTrial requires joint verification. the outer tag alone
// does not authenticate the payload. the trial fixes the mode at both
// ends before nomination; a failed proof never selects another mode.
func NewDirectProofTrial(key [32]byte) ConnectorPeerDirectAuth {
	if !testing.Testing() || key == [32]byte{} {
		return ConnectorPeerDirectAuth{}
	}
	const headers = ConnectorPeerDirectHeaderBytes + PeerPacketOverhead - sha256.Size
	domain := []byte("tnl direct proof trial v1\x00")
	mac := hmac.New(sha256.New, key[:])
	var mu sync.Mutex
	var tag [sha256.Size]byte
	return ConnectorPeerDirectAuth{jointOnly: true, mac: func(body []byte) [sha256.Size]byte {
		// SealPacketTo and openPacket have bounded the outer and inner headers,
		// payload and endpoint tag. skip only the encrypted QUIC/probe bytes.
		mu.Lock()
		defer mu.Unlock()
		mac.Reset()
		_, _ = mac.Write(domain)
		_, _ = mac.Write(body[:headers])
		_, _ = mac.Write(body[len(body)-sha256.Size:])
		mac.Sum(tag[:0])
		return tag
	}}
}
