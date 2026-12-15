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

// authenticate both keys before the shared queue. this is the only source
// of data for the nominated reader. owner callbacks run outside the mux lock.
func (b connectivityPacketBinding) open(packet []byte, verify tunnelv1.PeerPacketAuth) ([]byte, bool) {
	bound, frame, err := b.auth.Open(packet)
	if err != nil || bound.Generation != b.generation || bound.Attempt != b.attempt {
		return nil, false
	}
	if _, ok := authenticatePacket(frame, verify, b.role, Direct); !ok {
		return nil, false
	}
	return frame, true
}

type connectivityCarrier struct {
	Carrier
	binding connectivityPacketBinding
	verify  tunnelv1.PeerPacketAuth
	admit   func(tunnelv1.PeerPacket) bool
	consent *connectivityConsent
}

func (c connectivityCarrier) allowed(packet tunnelv1.PeerPacket, sender uint8) bool {
	if !c.consent.valid() || packet.Path != Direct || packet.Sender != sender || packet.BindingGeneration != c.binding.generation {
		return false
	}
	// authority uses the header. never lend the authenticated buffer to a callback.
	packet.Payload = nil
	return c.admit == nil || c.admit(packet)
}

// arbitrary carrier callers do not own the endpoint's signed queue.
func (c connectivityCarrier) Send(ctx context.Context, frame []byte) error {
	inner, err := c.verify.Verify(frame)
	if err != nil || !c.allowed(inner, c.binding.role) {
		return ErrFrameDropped
	}
	packet, err := c.binding.seal(frame)
	if err != nil {
		return err
	}
	return c.Carrier.Send(ctx, packet)
}

func (c connectivityCarrier) Receive(ctx context.Context) ([]byte, error) {
	for {
		frame, err := c.Carrier.Receive(ctx)
		if err != nil {
			return nil, err
		}
		if packet, err := c.verify.Verify(frame); err == nil && c.allowed(packet, 1-c.binding.role) {
			return frame, nil
		}
	}
}

// one ICE attempt has a single endpoint reader and writer. the reader copies
// into endpoint storage before the next read. the socket writer owns its own
// copy even if a deadline interrupts a physical write.
type directICE struct {
	connectivityCarrier
	endpoint *Endpoint
	socket   *nominatedSocket
	close    func() error
	in       [iceSocketPacketBytes]byte
}

func (c *directICE) owner() *Endpoint { return c.endpoint }

func (c *directICE) Close() error { return c.close() }

func (c *directICE) receivePacket() (tunnelv1.PeerPacket, error) {
	for {
		n, _, err := c.socket.conn.ReadFromAddrPort(c.in[:])
		if err != nil {
			return tunnelv1.PeerPacket{}, err
		}
		// open authenticated these exact bytes before enqueue. recheck
		// consent and the owner's authority after the queue wait.
		packet, err := tunnelv1.ParseDirectPeerPacket(c.in[:n:n])
		if err == nil && c.allowed(packet, 1-c.binding.role) {
			return packet, nil
		}
	}
}

// pipeline a bounded burst through the shared writer. each packet has its own
// authority check, physical result and buffer lifetime. never retry a prefix.
func (c *directICE) sendPackets(frames []queuedFrame, until time.Time) (int, error) {
	var writes [directBurst]*iceSocketWrite
	var observations [directBurst]PacketEvent
	observe := c.endpoint.config.ObservePacket
	var failure error
	count := 0
	conn := c.socket.conn
	for _, frame := range frames {
		// enqueueLocked signed the frame and transferred exclusive ownership.
		inner, err := tunnelv1.ParseDirectPeerPacket(frame.data)
		if err != nil || !c.allowed(inner, c.binding.role) {
			continue
		}
		request := conn.newWrite(c.socket.remote)
		packet, err := c.binding.auth.SealTo(request.data[:], tunnelv1.ConnectorPeerDirect{Generation: c.binding.generation, Attempt: c.binding.attempt}, frame.data)
		if err != nil {
			conn.completeWrite(request, iceSocketWriteResult{})
			failure = err
			break
		}
		request.size = len(packet)
		writes[count] = request
		if observe != nil {
			observations[count] = PacketEvent{DirectUDP, Attempted, inner.Kind, len(inner.Payload)}
			observe(observations[count])
		}
		count++
	}
	if count != 0 {
		if err := conn.submitWrites(writes[:count], until); err != nil {
			for i, request := range writes[:count] {
				conn.completeWrite(request, iceSocketWriteResult{})
				if observe != nil {
					observations[i].Stage = SendDropped
					observe(observations[i])
				}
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
		if observe != nil {
			observations[i].Stage = SendDropped
			if n == size && err == nil {
				observations[i].Stage = Submitted
			}
			observe(observations[i])
		}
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
