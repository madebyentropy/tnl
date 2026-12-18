package tunnelv1

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

const (
	ConnectorPeerDirectHeaderBytes = 17
	ConnectorPeerDirectTagBytes    = sha256.Size
	MaxConnectorPeerDirectBytes    = ConnectorPeerDirectHeaderBytes + MaxPeerFrameBytes + ConnectorPeerDirectTagBytes
	MaxWholeDirectBytes            = ConnectorPeerDirectHeaderBytes + MaxPeerPacketBytes + PeerPacketOverhead + ConnectorPeerDirectTagBytes
	connectorPeerDirectMACDomain   = "tnl connector direct packet v1\x00"
)

// ConnectorPeerDirect binds packet delivery to one ICE attempt and network
// binding. the key comes from both endpoints' authenticated signaling transcript;
// it is distinct from the retained endpoint key and every relay envelope key.
type ConnectorPeerDirect struct {
	Generation uint64
	Attempt    uint64
}

func (d ConnectorPeerDirect) Seal(frame []byte, key [32]byte) ([]byte, error) {
	return ConnectorPeerDirectAuth{mac: singlePeerMAC(key, connectorPeerDirectMACDomain)}.Seal(d, frame)
}

// ConnectorPeerDirectAuth authenticates envelopes for one ICE attempt.
type ConnectorPeerDirectAuth struct {
	mac         peerMAC
	wholeDirect bool
	jointOnly   bool
}

func NewConnectorPeerDirectAuth(key [32]byte) ConnectorPeerDirectAuth {
	return ConnectorPeerDirectAuth{mac: newPeerMAC(key, connectorPeerDirectMACDomain)}
}

// WithWholeDirect allows a 1306-byte datagram on an ICE path. send whole
// data only after a full-size authenticated probe has made the round trip.
func (a ConnectorPeerDirectAuth) WithWholeDirect() ConnectorPeerDirectAuth {
	a.wholeDirect = true
	return a
}

func (a ConnectorPeerDirectAuth) Seal(d ConnectorPeerDirect, frame []byte) ([]byte, error) {
	return a.SealTo(nil, d, frame)
}

// SealTo borrows dst's capacity for one envelope. frame may already occupy
// its final position at dst[ConnectorPeerDirectHeaderBytes:]. otherwise dst
// and frame must not overlap. the caller owns the returned bytes.
func (a ConnectorPeerDirectAuth) SealTo(dst []byte, d ConnectorPeerDirect, frame []byte) ([]byte, error) {
	packet, _, err := a.SealPacketTo(dst, d, frame)
	return packet, err
}

// SealPacketTo also returns the inner header for admission. the caller
// owns the sealed bytes. the header holds no reference to the payload.
func (a ConnectorPeerDirectAuth) SealPacketTo(dst []byte, d ConnectorPeerDirect, frame []byte) ([]byte, PeerPacket, error) {
	inner, err := parsePeerPacket(frame, a.wholeDirect)
	if err != nil || a.mac == nil || d.Generation == 0 || d.Attempt == 0 || inner.BindingGeneration != d.Generation || inner.Path != 2 {
		return nil, PeerPacket{}, ErrPeerPacket
	}
	inner.Payload = nil
	size := ConnectorPeerDirectHeaderBytes + len(frame) + ConnectorPeerDirectTagBytes
	if cap(dst) < size {
		dst = make([]byte, size)
	}
	packet := dst[:ConnectorPeerDirectHeaderBytes:size]
	packet[0] = Version
	binary.BigEndian.PutUint64(packet[1:9], d.Generation)
	binary.BigEndian.PutUint64(packet[9:17], d.Attempt)
	packet = append(packet, frame...)
	tag := a.mac(packet)
	return append(packet, tag[:]...), inner, nil
}

func OpenConnectorPeerDirect(packet []byte, key [32]byte) (ConnectorPeerDirect, []byte, error) {
	return ConnectorPeerDirectAuth{mac: singlePeerMAC(key, connectorPeerDirectMACDomain)}.Open(packet)
}

func (a ConnectorPeerDirectAuth) Open(packet []byte) (ConnectorPeerDirect, []byte, error) {
	if a.jointOnly {
		return ConnectorPeerDirect{}, nil, ErrPeerPacket
	}
	d, frame, _, err := a.openPacket(packet)
	return d, frame, err
}

// Verify checks both independent MACs against the same parsed bytes and
// requires the nominated attempt and the expected sender.
func (a ConnectorPeerDirectAuth) Verify(packet []byte, want ConnectorPeerDirect, sender uint8, verify PeerPacketAuth) ([]byte, error) {
	d, frame, inner, err := a.openPacket(packet)
	if err != nil || d != want || inner.Sender != sender || !verify.authentic(frame, inner) {
		return nil, ErrPeerPacket
	}
	return frame, nil
}

func (a ConnectorPeerDirectAuth) openPacket(packet []byte) (ConnectorPeerDirect, []byte, PeerPacket, error) {
	if len(packet) <= ConnectorPeerDirectHeaderBytes+ConnectorPeerDirectTagBytes+PeerPacketOverhead || len(packet) > MaxWholeDirectBytes || !a.wholeDirect && len(packet) > MaxConnectorPeerDirectBytes || packet[0] != Version || a.mac == nil {
		return ConnectorPeerDirect{}, nil, PeerPacket{}, ErrPeerPacket
	}
	end := len(packet) - ConnectorPeerDirectTagBytes
	tag := a.mac(packet[:end])
	if !hmac.Equal(tag[:], packet[end:]) {
		return ConnectorPeerDirect{}, nil, PeerPacket{}, ErrPeerPacket
	}
	d := ConnectorPeerDirect{Generation: binary.BigEndian.Uint64(packet[1:9]), Attempt: binary.BigEndian.Uint64(packet[9:17])}
	frame := packet[ConnectorPeerDirectHeaderBytes:end]
	inner, err := parsePeerPacket(frame, a.wholeDirect)
	if err != nil || d.Generation == 0 || d.Attempt == 0 || inner.BindingGeneration != d.Generation || inner.Path != 2 {
		return ConnectorPeerDirect{}, nil, PeerPacket{}, ErrPeerPacket
	}
	return d, frame, inner, nil
}
