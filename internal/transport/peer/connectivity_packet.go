//go:build !js || !wasm

package peer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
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
	frame, err := b.auth.Verify(packet, tunnelv1.ConnectorPeerDirect{Generation: b.generation, Attempt: b.attempt}, 1-b.role, verify)
	return frame, err == nil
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

// one ICE attempt has a single endpoint reader and writer. whole packets move
// from the reader to the endpoint, and from the endpoint to the socket writer.
type directICE struct {
	connectivityCarrier
	endpoint *Endpoint
	socket   *nominatedSocket
	close    func() error
}

func (c *directICE) owner() *Endpoint { return c.endpoint }

func (c *directICE) Close() error { return c.close() }

func (c *directICE) receivePackets(frames []ForwardDatagram) (int, error) {
	var packets [directBurst]*iceDatagram
	for {
		n, err := c.socket.conn.readPackets(packets[:len(frames)])
		if err != nil {
			return 0, err
		}
		ready := 0
		for _, b := range packets[:n] {
			// open authenticated these exact bytes before enqueue. recheck
			// consent and the owner's authority after the queue wait.
			packet, err := tunnelv1.ParseDirectPeerPacket(b.data[:b.size:b.size])
			if err != nil || !c.allowed(packet, 1-c.binding.role) {
				b.Release()
				continue
			}
			frames[ready] = ForwardDatagram{packet: packet, nominated: b}
			ready++
		}
		if ready > 0 {
			return ready, nil
		}
	}
}

// seal the next ready burst while the previous one is on the socket. never
// carry an admission decision across that wait or post a second write before
// learning the first result. a lone packet goes straight to the writer.
func (c *directICE) sendPackets(frames []queuedFrame, until time.Time) (int, error) {
	if len(frames) == 0 || len(frames) > directTurn {
		return 0, ErrConfiguration
	}
	conn := c.socket.conn
	var pending *iceWriteBurst
	sent := 0
	for start := 0; start < len(frames); start += directBurst {
		group := frames[start:min(start+directBurst, len(frames))]
		var sealed [directBurst][]byte
		var headers [directBurst]tunnelv1.PeerPacket
		var sealErr error
		for i, frame := range group {
			// the delivery header reserved by enqueueLocked also fits the
			// smaller direct header. the inner frame stays in its final place.
			var dst []byte
			if frame.buffer != nil {
				dst = frame.buffer.data[tunnelv1.PeerDeliveryHeaderBytes-tunnelv1.ConnectorPeerDirectHeaderBytes:]
			}
			sealed[i], headers[i], sealErr = c.binding.auth.SealPacketTo(dst, tunnelv1.ConnectorPeerDirect{
				Generation: c.binding.generation, Attempt: c.binding.attempt,
			}, frame.data)
			if sealErr != nil {
				break
			}
		}
		if pending != nil {
			n, err := pending.directResult()
			sent += n
			if err != nil {
				if sealErr != nil {
					return sent, errors.Join(err, sealErr)
				}
				return sent, err
			}
		}
		if sealErr != nil {
			return sent, sealErr
		}
		pending = conn.newBurst(c.socket.remote, len(group))
		pending.direct, pending.revision, pending.epoch = c, group[0].revision, group[0].epoch
		pending.kind, pending.whole = group[0].kind, len(group[0].data) > tunnelv1.MaxPeerFrameBytes
		count := 0
		for i := range group {
			frame := &group[i]
			inner := headers[i]
			if !c.allowed(inner, c.binding.role) {
				continue
			}
			r := &pending.requests[count]
			r.data, r.buffer, r.header = sealed[i], frame.buffer, inner
			frame.buffer = nil
			if observe := c.endpoint.config.ObservePacket; observe != nil {
				r.observe = observe
				r.event = PacketEvent{DirectUDP, Direct, Attempted, inner.Kind, len(frame.data) - tunnelv1.PeerPacketOverhead}
				observe(r.event)
			}
			count++
		}
		pending.requests = pending.requests[:count]
		if count == 0 {
			pending.release()
			return sent, ErrFrameDropped
		}
		if err := conn.submitWrites(pending, until); err != nil {
			for i := range pending.requests {
				pending.finish(i, iceSocketWriteResult{err: err})
			}
			pending.release()
			return sent, err
		}
	}
	n, err := pending.directResult()
	sent += n
	if err == nil && sent < len(frames) {
		err = ErrFrameDropped
	}
	return sent, err
}

func (burst *iceWriteBurst) directResult() (int, error) {
	count, sent := len(burst.requests), 0
	var failure error
	// a single write in the fallback suffix can still be blocked. only
	// results published before the deadline are available to this caller.
	waitErr := burst.wait()
	if waitErr != nil {
		count = int(burst.completed.Load())
	}
	for i := range count {
		request := &burst.requests[i]
		result := request.result
		if result.n == len(request.data) {
			sent++
		}
		switch err := directWriteResult(len(request.data), result.n, result.err); err {
		case nil, ErrFrameDropped:
		default:
			if failure == nil {
				failure = err
			}
		}
	}
	if waitErr != nil {
		return sent, errors.Join(failure, waitErr)
	}
	burst.release()
	if failure == nil && sent < count {
		failure = ErrFrameDropped
	}
	return sent, failure
}
