package tunnelv1

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

const (
	// protected fragments fit even on a 1200-byte outer path.
	// a 1200-byte inner packet takes at most two bounded fragments.
	MaxPeerPacketBytes = 1200
	PeerFragmentBytes  = 1000
	PeerPacketOverhead = 25 + 32
	MaxPeerFrameBytes  = PeerFragmentBytes + PeerPacketOverhead
	// the shared outer delivery header binds a frame or stream to one exact
	// introduction and its current delivery generation. it does not authorize a target.
	PeerDeliveryHeaderBytes = 1 + 16 + 8
	PeerDeliveryTagBytes    = sha256.Size
	peerDeliveryOverhead    = PeerDeliveryHeaderBytes + PeerPacketOverhead + PeerDeliveryTagBytes
	MaxPeerDeliveryBytes    = PeerDeliveryHeaderBytes + MaxPeerFrameBytes + PeerDeliveryTagBytes
	// protected UDP only. reliable streams retain the fragment bound.
	MaxWholeRelayBytes = peerDeliveryOverhead + MaxPeerPacketBytes
)

var ErrPeerPacket = errors.New("peer packet is invalid")

// PeerDeliveryMode separates datagram authentication from framed stream
// authentication even when two carrier bindings accidentally share a key.
type PeerDeliveryMode byte

const (
	PeerDeliveryDatagram PeerDeliveryMode = 1
	PeerDeliveryStream   PeerDeliveryMode = 2
)

const peerDeliveryMACDomain = "tnl-peer-delivery-v1\x00"
const peerPacketMACDomain = "connector_peer\x00"

func (mode PeerDeliveryMode) valid() bool {
	return mode == PeerDeliveryDatagram || mode == PeerDeliveryStream
}

type PeerDelivery struct {
	Pair       [16]byte
	Generation uint64
}

// ParsePeerDeliveryIdentifier decodes the control-issued header identifier,
// never a saved pair ID. possessing this identifier grants no access.
func ParsePeerDeliveryIdentifier(encoded string) ([16]byte, error) {
	var id [16]byte
	if len(encoded) != base64.RawURLEncoding.EncodedLen(len(id)) {
		return id, ErrPeerPacket
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(b) != len(id) || base64.RawURLEncoding.EncodeToString(b) != encoded {
		return id, ErrPeerPacket
	}
	copy(id[:], b)
	if id == [16]byte{} {
		return [16]byte{}, ErrPeerPacket
	}
	return id, nil
}

func (d PeerDelivery) Valid() bool { return d.Pair != [16]byte{} && d.Generation != 0 }

func (d PeerDelivery) Header() ([PeerDeliveryHeaderBytes]byte, error) {
	var b [PeerDeliveryHeaderBytes]byte
	if !d.Valid() {
		return b, ErrPeerPacket
	}
	b[0] = Version
	copy(b[1:17], d.Pair[:])
	binary.BigEndian.PutUint64(b[17:], d.Generation)
	return b, nil
}

func ParsePeerDeliveryHeader(b []byte) (PeerDelivery, error) {
	if len(b) != PeerDeliveryHeaderBytes || b[0] != Version {
		return PeerDelivery{}, ErrPeerPacket
	}
	var d PeerDelivery
	copy(d.Pair[:], b[1:17])
	d.Generation = binary.BigEndian.Uint64(b[17:])
	if !d.Valid() {
		return PeerDelivery{}, ErrPeerPacket
	}
	return d, nil
}

// Seal authenticates the version, exact delivery identifier, generation, mode,
// and entire inner frame, including the inner MAC. the identifier is not a grant.
func (d PeerDelivery) Seal(mode PeerDeliveryMode, key [32]byte, frame []byte) ([]byte, error) {
	return singlePeerDeliveryAuth(mode, key).Seal(d, frame)
}

// PeerDeliveryAuth belongs to one relay envelope key and transport mode.
type PeerDeliveryAuth struct {
	mac        peerMAC
	wholeRelay bool
	service    bool
}

// a public peer has one inner binding for its entire run. each carrier
// revision is authenticated separately in the delivery header.
func (a PeerDeliveryAuth) WithServiceBinding() PeerDeliveryAuth {
	a.service = true
	return a
}

func (a PeerDeliveryAuth) matches(p PeerPacket, d PeerDelivery) bool {
	if a.service {
		return p.BindingGeneration == 1
	}
	return p.BindingGeneration == d.Generation
}

func singlePeerDeliveryAuth(mode PeerDeliveryMode, key [32]byte) PeerDeliveryAuth {
	if !mode.valid() {
		return PeerDeliveryAuth{}
	}
	return PeerDeliveryAuth{mac: singlePeerMAC(key, peerDeliveryMACDomain+string(byte(mode)))}
}

func NewPeerDeliveryAuth(mode PeerDeliveryMode, key [32]byte) PeerDeliveryAuth {
	if !mode.valid() {
		return PeerDeliveryAuth{}
	}
	return PeerDeliveryAuth{mac: newPeerMAC(key, peerDeliveryMACDomain+string(byte(mode)))}
}

// NewRelayDatagramAuth accepts full-size probes and whole relay packets as
// well as v1 fragments. it cannot authenticate a stream introduction.
func NewRelayDatagramAuth(key [32]byte) PeerDeliveryAuth {
	a := NewPeerDeliveryAuth(PeerDeliveryDatagram, key)
	a.wholeRelay = true
	return a
}

func (a PeerDeliveryAuth) parse(frame []byte) (PeerPacket, error) {
	if a.wholeRelay {
		return ParseRelayPeerPacket(frame)
	}
	return ParsePeerPacket(frame)
}

func (a PeerDeliveryAuth) Seal(d PeerDelivery, frame []byte) ([]byte, error) {
	return a.SealTo(nil, d, frame)
}

// SealTo borrows dst's capacity for the complete authenticated envelope.
// frame may already occupy its final position at dst[PeerDeliveryHeaderBytes:].
// otherwise dst and frame must not overlap. the caller owns the returned bytes.
func (a PeerDeliveryAuth) SealTo(dst []byte, d PeerDelivery, frame []byte) ([]byte, error) {
	header, err := d.Header()
	if err != nil || a.mac == nil {
		return nil, ErrPeerPacket
	}
	if p, err := a.parse(frame); err != nil || !a.matches(p, d) {
		return nil, ErrPeerPacket
	}
	size := len(header) + len(frame) + PeerDeliveryTagBytes
	if cap(dst) < size {
		dst = make([]byte, size)
	}
	b := dst[:0:size]
	b = append(b, header[:]...)
	b = append(b, frame...)
	tag := a.mac(b)
	return append(b, tag[:]...), nil
}

// OpenPeerDelivery rejects unauthenticated headers before returning the frame.
func OpenPeerDelivery(b []byte, mode PeerDeliveryMode, key [32]byte) (PeerDelivery, []byte, error) {
	return singlePeerDeliveryAuth(mode, key).Open(b)
}

func (a PeerDeliveryAuth) Open(b []byte) (PeerDelivery, []byte, error) {
	d, frame, _, err := a.OpenPacket(b)
	return d, frame, err
}

// OpenPacket verifies the delivery MAC and returns the parsed inner packet
// alongside its frame. both borrow b. only the endpoints verify the inner MAC.
func (a PeerDeliveryAuth) OpenPacket(b []byte) (PeerDelivery, []byte, PeerPacket, error) {
	if len(b) <= peerDeliveryOverhead || len(b) > MaxWholeRelayBytes || !a.wholeRelay && len(b) > MaxPeerDeliveryBytes || a.mac == nil {
		return PeerDelivery{}, nil, PeerPacket{}, ErrPeerPacket
	}
	d, err := ParsePeerDeliveryHeader(b[:PeerDeliveryHeaderBytes])
	if err != nil {
		return PeerDelivery{}, nil, PeerPacket{}, err
	}
	frameEnd := len(b) - PeerDeliveryTagBytes
	frame := b[PeerDeliveryHeaderBytes:frameEnd:frameEnd]
	p, err := a.parse(frame)
	if err != nil || !a.matches(p, d) {
		return PeerDelivery{}, nil, PeerPacket{}, ErrPeerPacket
	}
	tag := a.mac(b[:frameEnd])
	if !hmac.Equal(tag[:], b[frameEnd:]) {
		return PeerDelivery{}, nil, PeerPacket{}, ErrPeerPacket
	}
	return d, frame, p, nil
}

// WritePeerDeliveryFrame and ReadPeerDeliveryFrame bound reliable carrier
// allocations before inspecting the authenticated v1 envelope.
func WritePeerDeliveryFrame(w io.Writer, b []byte, mode PeerDeliveryMode, key [32]byte) error {
	return singlePeerDeliveryAuth(mode, key).WriteFrame(w, b)
}

func (a PeerDeliveryAuth) WriteFrame(w io.Writer, b []byte) error {
	if len(b) > MaxPeerDeliveryBytes {
		return ErrPeerPacket
	}
	if _, _, err := a.Open(b); err != nil {
		return err
	}
	return writeReliablePeerFrame(w, b)
}

// SealFrameTo writes one length-prefixed delivery into the caller's stream
// buffer. dst and frame must not overlap. no partial frame is returned.
func (a PeerDeliveryAuth) SealFrameTo(dst []byte, d PeerDelivery, frame []byte) ([]byte, error) {
	if len(frame) > MaxPeerFrameBytes {
		return nil, ErrPeerPacket
	}
	size := 2 + PeerDeliveryHeaderBytes + len(frame) + PeerDeliveryTagBytes
	if len(dst) < size {
		return nil, io.ErrShortBuffer
	}
	wire, err := a.SealTo(dst[2:size:size], d, frame)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(dst, uint16(len(wire)))
	return dst[:size:size], nil
}

func ReadPeerDeliveryFrame(r io.Reader, mode PeerDeliveryMode, key [32]byte) (PeerDelivery, []byte, error) {
	return singlePeerDeliveryAuth(mode, key).ReadFrame(r)
}

func (a PeerDeliveryAuth) ReadFrame(r io.Reader) (PeerDelivery, []byte, error) {
	b, err := readReliablePeerFrame(r, peerDeliveryOverhead, MaxPeerDeliveryBytes)
	if err != nil {
		return PeerDelivery{}, nil, err
	}
	return a.Open(b)
}

type PeerPacketKind uint8

const (
	PeerData PeerPacketKind = iota + 1
	PeerProbe
	PeerProbeReply
)

// PeerPacket carries encrypted inner QUIC bytes or a path challenge. the MAC
// binds the stable session key, binding revision, direction, path, sequence,
// and fragments. relays authenticate only the separate delivery envelope.
// receiving this shape alone grants neither target access nor a direct path.
type PeerPacket struct {
	BindingGeneration uint64
	Kind              PeerPacketKind
	Sender            uint8
	Path              uint8
	Sequence          uint64
	Fragment          uint8
	Total             uint16
	Payload           []byte
	MAC               [32]byte
}

func (p PeerPacket) Validate() error {
	return p.validate(false)
}

func (p PeerPacket) validate(whole bool) error {
	if p.BindingGeneration == 0 || p.Sender > 1 || p.Path > 2 || p.Sequence == 0 || len(p.Payload) == 0 {
		return ErrPeerPacket
	}
	if len(p.Payload) > PeerFragmentBytes {
		// a size challenge and its echo always fill the largest packet.
		if !whole || p.Fragment != 0 || len(p.Payload) != int(p.Total) || p.Total > MaxPeerPacketBytes {
			return ErrPeerPacket
		}
		if p.Kind == PeerData || (p.Kind == PeerProbe || p.Kind == PeerProbeReply) && p.Total == MaxPeerPacketBytes {
			return nil
		}
		return ErrPeerPacket
	}
	switch p.Kind {
	case PeerData:
		if p.Total == 0 || p.Total > MaxPeerPacketBytes || int(p.Fragment)*PeerFragmentBytes >= int(p.Total) || len(p.Payload) != min(PeerFragmentBytes, int(p.Total)-int(p.Fragment)*PeerFragmentBytes) {
			return ErrPeerPacket
		}
	case PeerProbe, PeerProbeReply:
		if p.Total != 16 || p.Fragment != 0 || len(p.Payload) != 16 {
			return ErrPeerPacket
		}
	default:
		return ErrPeerPacket
	}
	return nil
}

// AuthenticatedBytes is the canonical MAC input, excluding the MAC itself.
func (p PeerPacket) AuthenticatedBytes() ([]byte, error) {
	return p.authenticatedBytes(nil, false)
}

func (p PeerPacket) authenticatedBytes(dst []byte, whole bool) ([]byte, error) {
	if err := p.validate(whole); err != nil {
		return nil, err
	}
	size := PeerPacketOverhead + len(p.Payload)
	if cap(dst) < size {
		dst = make([]byte, size)
	}
	b := dst[: 25+len(p.Payload) : size]
	b[0], b[1], b[2], b[3], b[4] = Version, byte(p.Kind), p.Sender, p.Path, p.Fragment
	binary.BigEndian.PutUint64(b[5:13], p.Sequence)
	binary.BigEndian.PutUint16(b[13:15], p.Total)
	binary.BigEndian.PutUint16(b[15:17], uint16(len(p.Payload)))
	binary.BigEndian.PutUint64(b[17:25], p.BindingGeneration)
	copy(b[25:], p.Payload)
	return b, nil
}

func (p PeerPacket) MarshalBinary() ([]byte, error) {
	b, err := p.AuthenticatedBytes()
	if err != nil {
		return nil, err
	}
	return append(b, p.MAC[:]...), nil
}

func ParsePeerPacket(b []byte) (PeerPacket, error) {
	return parsePeerPacket(b, false)
}

// ParseDirectPeerPacket also recognizes whole packets and full-size probes.
// it checks framing only and rejects relay paths.
func ParseDirectPeerPacket(b []byte) (PeerPacket, error) {
	p, err := parsePeerPacket(b, true)
	if err != nil || p.Path != 2 {
		return PeerPacket{}, ErrPeerPacket
	}
	return p, nil
}

// ParseRelayPeerPacket checks framing on the two relay paths, including the
// whole-packet datagram extension. it does not authenticate either MAC.
func ParseRelayPeerPacket(b []byte) (PeerPacket, error) {
	p, err := parsePeerPacket(b, true)
	if err != nil || p.Path > 1 {
		return PeerPacket{}, ErrPeerPacket
	}
	return p, nil
}

func parsePeerPacket(b []byte, whole bool) (PeerPacket, error) {
	if len(b) <= PeerPacketOverhead || len(b) > MaxPeerPacketBytes+PeerPacketOverhead || b[0] != Version || int(binary.BigEndian.Uint16(b[15:17])) != len(b)-PeerPacketOverhead {
		return PeerPacket{}, ErrPeerPacket
	}
	p := PeerPacket{Kind: PeerPacketKind(b[1]), Sender: b[2], Path: b[3], Fragment: b[4], Sequence: binary.BigEndian.Uint64(b[5:13]), Total: binary.BigEndian.Uint16(b[13:15]), BindingGeneration: binary.BigEndian.Uint64(b[17:25]), Payload: b[25 : len(b)-32]}
	copy(p.MAC[:], b[len(b)-32:])
	if err := p.validate(whole); err != nil {
		return PeerPacket{}, err
	}
	return p, nil
}

// SignPeerPacketFrame authenticates an endpoint frame with the stable session
// key. relay envelope keys must never be used for this MAC.
func SignPeerPacketFrame(packet PeerPacket, key [32]byte) ([]byte, error) {
	return PeerPacketAuth{mac: singlePeerMAC(key, peerPacketMACDomain)}.Sign(packet)
}

// PeerPacketAuth authenticates frames with one endpoint-only session key.
type PeerPacketAuth struct {
	mac         peerMAC
	wholeDirect bool
	wholeRelay  bool
}

func NewPeerPacketAuth(key [32]byte) PeerPacketAuth {
	return PeerPacketAuth{mac: newPeerMAC(key, peerPacketMACDomain)}
}

// WithWholeDirect allows the direct-only size extension alongside v1 fragments.
func (a PeerPacketAuth) WithWholeDirect() PeerPacketAuth {
	a.wholeDirect = true
	return a
}

// WithWholeRelay allows full-size probes and whole data on relay paths.
func (a PeerPacketAuth) WithWholeRelay() PeerPacketAuth {
	a.wholeRelay = true
	return a
}

func (a PeerPacketAuth) whole(path uint8) bool {
	return path == 2 && a.wholeDirect || path < 2 && a.wholeRelay
}

func (a PeerPacketAuth) Sign(packet PeerPacket) ([]byte, error) {
	return a.SignTo(nil, packet)
}

// SignTo borrows dst's capacity for the complete signed frame. dst and the
// payload must not overlap. the caller owns the returned bytes.
func (a PeerPacketAuth) SignTo(dst []byte, packet PeerPacket) ([]byte, error) {
	if a.mac == nil {
		return nil, ErrPeerPacket
	}
	unsigned, err := packet.authenticatedBytes(dst, a.whole(packet.Path))
	if err != nil {
		return nil, err
	}
	tag := a.mac(unsigned)
	return append(unsigned, tag[:]...), nil
}

func VerifyPeerPacketFrame(frame []byte, key [32]byte) (PeerPacket, error) {
	return PeerPacketAuth{mac: singlePeerMAC(key, peerPacketMACDomain)}.Verify(frame)
}

func (a PeerPacketAuth) Verify(frame []byte) (PeerPacket, error) {
	packet, err := parsePeerPacket(frame, a.wholeDirect || a.wholeRelay)
	if err != nil || !a.authentic(frame, packet) {
		return PeerPacket{}, ErrPeerPacket
	}
	return packet, nil
}

// the caller has parsed this exact frame and checked its bounds. the
// endpoint key still has its own path and packet size restrictions.
func (a PeerPacketAuth) authentic(frame []byte, packet PeerPacket) bool {
	if a.mac == nil || len(frame) > MaxPeerFrameBytes && !a.whole(packet.Path) {
		return false
	}
	tag := a.mac(frame[:len(frame)-sha256.Size])
	return hmac.Equal(tag[:], packet.MAC[:])
}

// ConnectorPeerBindingProbe binds one role-initiated round trip to the exact
// control operation and physical path nonce. the canonical tuple is shared by
// endpoints and control; relays cannot mint its authenticated reply frame.
func ConnectorPeerBindingProbe(pairID, operationID string, generation int64, challenge string, role, path uint8, nonce []byte) ([16]byte, error) {
	var probe [16]byte
	if pairID == "" || len(pairID) > 256 || operationID == "" || len(operationID) > 256 || generation < 1 ||
		challenge == "" || len(challenge) > 256 || role > 1 || path > 1 || len(nonce) != 16 {
		return probe, ErrPeerPacket
	}
	tuple, err := json.Marshal([]any{pairID, operationID, generation, challenge, role, path, base64.RawURLEncoding.EncodeToString(nonce)})
	if err != nil {
		return probe, ErrPeerPacket
	}
	digest := sha256.Sum256(append([]byte("tnl connector peer binding probe v1\x00"), tuple...))
	copy(probe[:], digest[:16])
	return probe, nil
}

// WritePeerFrame and ReadPeerFrame preserve packet boundaries on a reliable
// carrier. readers reject an oversized length before allocating its payload.
func WritePeerFrame(w io.Writer, b []byte) error {
	if _, err := ParsePeerPacket(b); err != nil {
		return err
	}
	return writeReliablePeerFrame(w, b)
}

func ReadPeerFrame(r io.Reader) ([]byte, error) {
	b, err := readReliablePeerFrame(r, PeerPacketOverhead, MaxPeerFrameBytes)
	if err != nil {
		return nil, err
	}
	if _, err := ParsePeerPacket(b); err != nil {
		return nil, err
	}
	return b, nil
}

type peerFrameBuffer [2 + MaxPeerDeliveryBytes]byte

var peerFrameBuffers = sync.Pool{New: func() any { return new(peerFrameBuffer) }}

// both formats validate their own bytes before submission. the writer borrows
// the length and payload together for one call, even if it accepts only a prefix.
func writeReliablePeerFrame(w io.Writer, b []byte) error {
	buf := peerFrameBuffers.Get().(*peerFrameBuffer)
	defer peerFrameBuffers.Put(buf)
	size := 2 + len(b)
	binary.BigEndian.PutUint16(buf[:2], uint16(len(b)))
	copy(buf[2:], b)
	n, err := w.Write(buf[:size:size])
	if err == nil && n != size {
		return io.ErrShortWrite
	}
	return err
}

// PeerDeliveryFrameSize bounds a stream record before reading its body.
// the returned size includes the two-byte length prefix.
func PeerDeliveryFrameSize(header []byte) (int, error) {
	return reliablePeerFrameSize(header, peerDeliveryOverhead, MaxPeerDeliveryBytes)
}

func reliablePeerFrameSize(header []byte, overhead, limit int) (int, error) {
	if len(header) < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n <= overhead || n > limit {
		return 0, ErrPeerPacket
	}
	return 2 + n, nil
}

func readReliablePeerFrame(r io.Reader, overhead, limit int) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size, err := reliablePeerFrameSize(header[:], overhead, limit)
	if err != nil {
		return nil, err
	}
	b := make([]byte, size-2)
	if _, err := io.ReadFull(r, b); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}
