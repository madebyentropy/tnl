//go:build !js || !wasm

package peer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// each ICE attempt gets a separate envelope key. a delayed frame from an old
// nomination cannot pass a new agent's dispatch filter, even on the same address.
// the retained endpoint's independent replay history is never reset.
func connectivityPacketKey(sessionKey [32]byte, binding ConnectivityBinding, offer, answer tunnelv1.ConnectorPeerConnectivity) [32]byte {
	mac := hmac.New(sha256.New, sessionKey[:])
	_, _ = mac.Write([]byte("tnl connector direct attempt v1\x00"))
	transcript, _ := json.Marshal([]any{binding.Revision, offer, answer})
	_, _ = mac.Write(transcript)
	var key [32]byte
	copy(key[:], mac.Sum(nil))
	return key
}

type connectivityPacketBinding struct {
	auth                tunnelv1.ConnectorPeerDirectAuth
	generation, attempt uint64
	role                uint8
}

func (b connectivityPacketBinding) seal(frame []byte) ([]byte, error) {
	return b.auth.Seal(tunnelv1.ConnectorPeerDirect{Generation: b.generation, Attempt: b.attempt}, frame)
}

func (b connectivityPacketBinding) open(packet []byte) ([]byte, bool) {
	bound, frame, err := b.auth.Open(packet)
	if err != nil || bound.Generation != b.generation || bound.Attempt != b.attempt {
		return nil, false
	}
	inner, err := tunnelv1.ParseDirectPeerPacket(frame)
	if err != nil || inner.Path != Direct || inner.Sender == b.role || inner.BindingGeneration != b.generation {
		return nil, false
	}
	return frame, true
}

type connectivityCarrier struct {
	Carrier
	binding   connectivityPacketBinding
	admit     func([]byte) bool
	sendAdmit func([]byte) bool
	consent   *connectivityConsent
}

func (c connectivityCarrier) Send(ctx context.Context, frame []byte) error {
	packet, err := c.sealTo(nil, frame)
	if err != nil {
		return err
	}
	return c.Carrier.Send(ctx, packet)
}

func (c connectivityCarrier) sealTo(dst, frame []byte) ([]byte, error) {
	if !c.consent.valid() || c.sendAdmit != nil && !c.sendAdmit(frame) {
		return nil, ErrFrameDropped
	}
	return c.binding.auth.SealTo(dst, tunnelv1.ConnectorPeerDirect{Generation: c.binding.generation, Attempt: c.binding.attempt}, frame)
}

// the nominated socket has opened the attempt envelope. recheck consent and
// the owner's authority after the queue wait, before passing the frame on.
func (c connectivityCarrier) accepts(frame []byte) bool {
	return c.consent.valid() && (c.admit == nil || c.admit(frame))
}

func (c connectivityCarrier) Receive(ctx context.Context) ([]byte, error) {
	for {
		frame, err := c.Carrier.Receive(ctx)
		if err != nil {
			return nil, err
		}
		if c.accepts(frame) {
			return frame, nil
		}
	}
}

// one ICE attempt has a single endpoint reader and writer. the reader copies
// into endpoint storage before the next read. the socket writer owns its own
// copy even if a deadline interrupts a physical write.
type directICE struct {
	connectivityCarrier
	socket *nominatedSocket
	close  func() error
	in     [iceSocketPacketBytes]byte
}

func (c *directICE) Close() error { return c.close() }

func (c *directICE) receivePacket() ([]byte, error) {
	for {
		n, _, err := c.socket.conn.ReadFromAddrPort(c.in[:])
		if err != nil {
			return nil, err
		}
		if frame := c.in[:n:n]; c.accepts(frame) {
			return frame, nil
		}
	}
}

// pipeline a bounded burst through the shared writer. each packet has its own
// authority check, physical result and buffer lifetime. never retry a prefix.
func (c *directICE) sendPackets(frames []queuedFrame, until time.Time) (int, error) {
	var writes [directBurst]*iceSocketWrite
	var failure error
	count := 0
	conn := c.socket.conn
	for _, frame := range frames {
		request := conn.newWrite(c.socket.remote)
		packet, err := c.sealTo(request.data[:], frame.data)
		if err != nil {
			conn.completeWrite(request, iceSocketWriteResult{})
			if err == ErrFrameDropped {
				continue
			}
			failure = err
			break
		}
		request.size = len(packet)
		writes[count] = request
		count++
	}
	if count != 0 {
		if err := conn.submitWrites(writes[:count], until); err != nil {
			for _, request := range writes[:count] {
				conn.completeWrite(request, iceSocketWriteResult{})
			}
			return 0, err
		}
	}
	sent := 0
	// all writes share a deadline. waiting on the tail lets the socket run
	// through a burst without a sender wakeup per datagram.
	for i := count - 1; i >= 0; i-- {
		request := writes[i]
		size := request.size
		n, err := conn.waitWrite(request)
		if n == size {
			sent++
		}
		switch err := directWriteResult(size, n, err); err {
		case nil, ErrFrameDropped:
		default:
			if failure == nil {
				failure = err
			}
		}
	}
	if failure == nil && sent < len(frames) {
		failure = ErrFrameDropped
	}
	return sent, failure
}
