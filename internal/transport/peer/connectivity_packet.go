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

func (c connectivityCarrier) open(packet []byte) ([]byte, bool) {
	frame, ok := c.binding.open(packet)
	return frame, ok && c.consent.valid() && (c.admit == nil || c.admit(frame))
}

func (c connectivityCarrier) Receive(ctx context.Context) ([]byte, error) {
	for {
		packet, err := c.Carrier.Receive(ctx)
		if err != nil {
			return nil, err
		}
		if frame, ok := c.open(packet); ok {
			return frame, nil
		}
	}
}

// one ICE attempt has a single endpoint reader and writer. the reader copies
// into endpoint storage before the next read. the socket writer owns its own
// copy even if a deadline interrupts a physical write.
type directICE struct {
	connectivityCarrier
	ice     ICECarrier
	close   func() error
	in, out [iceSocketPacketBytes]byte
	timer   *time.Timer
	expired chan struct{}
}

func (c *directICE) Close() error { return c.close() }

func (c *directICE) receivePacket() ([]byte, error) {
	for {
		n, err := c.ice.Conn.Read(c.in[:])
		if err != nil {
			return nil, err
		}
		if frame, ok := c.open(c.in[:n:n]); ok {
			return frame, nil
		}
	}
}

func (c *directICE) sendPacket(frame []byte, until time.Time) error {
	packet, err := c.sealTo(c.out[:], frame)
	if err != nil {
		return err
	}
	remaining := time.Until(until)
	if remaining <= 0 {
		return context.DeadlineExceeded
	}
	// a fired timer retires this attempt. join it before returning the write
	// result and only reuse a timer that was stopped before its callback ran.
	if c.timer == nil {
		c.expired = make(chan struct{})
		c.timer = time.AfterFunc(remaining, func() {
			_ = c.Close()
			close(c.expired)
		})
	} else {
		c.timer.Reset(remaining)
	}
	err = c.ice.write(packet)
	if !c.timer.Stop() {
		<-c.expired
		return context.DeadlineExceeded
	}
	return err
}
