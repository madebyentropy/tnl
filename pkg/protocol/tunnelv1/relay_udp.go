package tunnelv1

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// relay UDP v2 shares a port with QUIC, STUN and direct packets. the first
// octet has both high bits clear. the opaque handle selects one TLS session;
// neither it nor an unauthenticated packet number grants delivery.
const (
	RelayExporter    = "EXPORTER-tnl-relay-udp-v2"
	RelayKeyBytes    = 16 + 2*32
	relayPrefix      = "\x3etn\x02"
	relayNumber      = len(relayPrefix) + 16
	relayHeader      = relayNumber + 8
	RelayUDPOverhead = relayHeader + 16
	MaxRelayUDPBytes = MaxWholeRelayBytes + RelayUDPOverhead
	// rotate well before the TLS 1.3 AES-GCM record limit. the record
	// number never resets, even across key changes or local write errors.
	relayEpochPackets = 1 << 20
	relayPacketLimit  = 1 << 52
)

var ErrRelayRecord = errors.New("invalid relay UDP record")

type RelayHandle [16]byte

func RelayUDPHandle(b []byte) (RelayHandle, bool) {
	if len(b) < RelayUDPOverhead || len(b) > MaxRelayUDPBytes || string(b[:len(relayPrefix)]) != relayPrefix {
		return RelayHandle{}, false
	}
	return RelayHandle(b[len(relayPrefix):relayNumber]), true
}

// each direction has one writer or one reader. packet numbers are independent
// of peer sequences: two fragments of one peer packet use different nonces.
type relayCipher struct {
	handle RelayHandle
	key    [32]byte
	epoch  uint64
	aead   cipher.AEAD
}

type RelayWriter struct {
	relayCipher
	next uint64
}

type RelayReader struct {
	relayCipher
	highest uint64
	seen    [256]uint64
}

func NewRelayRecords(material []byte, server bool) (RelayHandle, *RelayWriter, *RelayReader, error) {
	if len(material) != RelayKeyBytes {
		return RelayHandle{}, nil, nil, ErrRelayRecord
	}
	id := RelayHandle(material[:16])
	out, in := [32]byte(material[16:48]), [32]byte(material[48:])
	if server {
		out, in = in, out
	}
	return id, &RelayWriter{relayCipher: relayCipher{handle: id, key: out}, next: 1},
		&RelayReader{relayCipher: relayCipher{handle: id, key: in}}, nil
}

func (c *relayCipher) cipherFor(epoch uint64) (cipher.AEAD, error) {
	if c.aead != nil && c.epoch == epoch {
		return c.aead, nil
	}
	var info [8]byte
	binary.BigEndian.PutUint64(info[:], epoch)
	key, err := hkdf.Expand(sha256.New, c.key[:], "tnl-relay-udp-v2\x00"+string(info[:]), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (w *RelayWriter) Seal(dst, payload []byte) ([]byte, error) {
	if len(payload) > MaxWholeRelayBytes || len(dst) < len(payload)+RelayUDPOverhead || w.next == 0 || w.next >= relayPacketLimit {
		return nil, ErrRelayRecord
	}
	number := w.next
	w.next++
	epoch := number / relayEpochPackets
	aead, err := w.cipherFor(epoch)
	if err != nil {
		return nil, err
	}
	w.epoch, w.aead = epoch, aead
	copy(dst, relayPrefix)
	copy(dst[len(relayPrefix):], w.handle[:])
	binary.BigEndian.PutUint64(dst[relayNumber:], number)
	return aead.Seal(dst[:relayHeader], dst[relayHeader-12:relayHeader], payload, dst[:relayHeader]), nil
}

// Open authenticates before moving either the replay window or key epoch.
// ciphertext is borrowed from the socket reader; the result owns its bytes.
func (r *RelayReader) Open(record []byte) ([]byte, error) {
	return r.OpenTo(nil, record)
}

// OpenTo appends the authenticated payload to dst. the socket reader keeps
// ownership of record and can immediately reuse it for the next receive.
func (r *RelayReader) OpenTo(dst, record []byte) ([]byte, error) {
	id, ok := RelayUDPHandle(record)
	if !ok || id != r.handle {
		return nil, ErrRelayRecord
	}
	number := binary.BigEndian.Uint64(record[relayNumber:])
	slot := number % uint64(len(r.seen))
	if number == 0 || number >= relayPacketLimit || number+uint64(len(r.seen)) <= r.highest ||
		number/relayEpochPackets > r.epoch+1 || r.seen[slot] == number {
		return nil, ErrRelayRecord
	}
	epoch := number / relayEpochPackets
	aead, err := r.cipherFor(epoch)
	if err != nil {
		return nil, err
	}
	payload, err := aead.Open(dst, record[relayHeader-12:relayHeader], record[relayHeader:], record[:relayHeader])
	if err != nil {
		return nil, ErrRelayRecord
	}
	if number > r.highest {
		r.highest, r.epoch, r.aead = number, epoch, aead
	}
	r.seen[slot] = number
	return payload, nil
}
