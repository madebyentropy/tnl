//go:build tnlprooftest

package tunnelv1

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestDirectProofTrialRequiresBothKeys(t *testing.T) {
	// independent Python struct.pack and hmac.digest vector.
	golden, err := hex.DecodeString("01000000000000000100000000000000030101000200000000000000002a0003000300000000000000016162635e023da64ff969abf795ed93b48be699874696a855163d1b5aef138aa50381469b9664182c42204c69f3daed4d40e9d4664680d5f91a93f288431b00690d85eb")
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{7}
	a := NewDirectProofTrial(key).WithWholeDirect()
	full := NewConnectorPeerDirectAuth(key).WithWholeDirect()
	d := ConnectorPeerDirect{Generation: 1, Attempt: 3}
	v := NewPeerPacketAuth([32]byte{9}).WithWholeDirect()
	for _, size := range []int{3, 16, 200, 1000, 1200} {
		for _, kind := range []PeerPacketKind{PeerData, PeerProbe, PeerProbeReply} {
			if kind != PeerData && size != 16 && size != 1200 {
				continue
			}
			p := PeerPacket{Kind: kind, BindingGeneration: 1, Path: 2, Sequence: 42, Total: uint16(size), Payload: bytes.Repeat([]byte("abc"), size/3+1)[:size]}
			if size == 200 {
				p.Fragment, p.Total = 1, 1200
			}
			frame, err := v.Sign(p)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := a.Seal(d, frame)
			if err != nil || size == 3 && !bytes.Equal(wire, golden) {
				t.Fatal("wrong direct proof", err)
			}
			if got, err := a.Verify(wire, d, 0, v); err != nil || !bytes.Equal(got, frame) {
				t.Fatal("joint verification failed", err)
			}
			if _, raw, err := a.Open(wire); err == nil || raw != nil {
				t.Fatal("outer proof alone released bytes")
			}
			reject := func(auth ConnectorPeerDirectAuth, b []byte, want ConnectorPeerDirect, sender uint8, endpoint PeerPacketAuth) {
				t.Helper()
				if got, err := auth.Verify(b, want, sender, endpoint); err == nil || got != nil {
					t.Fatal("invalid joint proof released bytes")
				}
			}
			other, err := full.Seal(d, frame)
			if err != nil {
				t.Fatal(err)
			}
			reject(a, other, d, 0, v)
			reject(full, wire, d, 0, v)
			reject(a, wire, d, 1, v)
			reject(a, wire, ConnectorPeerDirect{Generation: 1, Attempt: 4}, 0, v)
			reject(a, wire, d, 0, NewPeerPacketAuth([32]byte{8}).WithWholeDirect())
			reject(NewDirectProofTrial([32]byte{8}).WithWholeDirect(), wire, d, 0, v)
			for i := range wire {
				reject(a, wire[:i], d, 0, v)
				wire[i] ^= 1
				reject(a, wire, d, 0, v)
				wire[i] ^= 1
			}
		}
	}
}
