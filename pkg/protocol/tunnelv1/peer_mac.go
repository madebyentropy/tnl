package tunnelv1

import (
	"crypto/hmac"
	"crypto/sha256"
	"sync"
)

type peerMAC func([]byte) [sha256.Size]byte

// existing single-frame callers don't need a lock or reusable digest state.
func singlePeerMAC(key [32]byte, domain string) peerMAC {
	if key == [32]byte{} {
		return nil
	}
	return func(frame []byte) [sha256.Size]byte {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write([]byte(domain))
		_, _ = mac.Write(frame)
		var tag [sha256.Size]byte
		mac.Sum(tag[:0])
		return tag
	}
}

// keep the keyed hash with its owner. no process-wide cache retains a retired
// session, delivery registration, or ICE attempt. only the digest is shared;
// the caller always owns the frame and gets a copy of the tag.
func newPeerMAC(key [32]byte, domain string) peerMAC {
	if key == [32]byte{} {
		return nil
	}
	mac := hmac.New(sha256.New, key[:])
	prefix := []byte(domain)
	var mu sync.Mutex
	var tag [sha256.Size]byte
	return func(frame []byte) [sha256.Size]byte {
		mu.Lock()
		defer mu.Unlock()
		mac.Reset()
		_, _ = mac.Write(prefix)
		_, _ = mac.Write(frame)
		mac.Sum(tag[:0])
		return tag
	}
}
