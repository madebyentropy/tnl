//go:build tnlquictest

package peer

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

func TestPacketSizeTrialFollowsDelivery(t *testing.T) {
	e := relaySelectionEndpoint(t, 0, time.Now(), RelayUDP)
	source := &quic.Config{}
	cfg := e.sessionQUICConfig(source)
	if source.Preferred1RTTPacketSize != nil || cfg.InitialPacketSize != 1200 || !cfg.DisablePathMTUDiscovery {
		t.Fatal("preference changed the caller or the QUIC MTU")
	}
	prefer := cfg.Preferred1RTTPacketSize
	if !*packetSizeTrial {
		if prefer != nil {
			t.Fatal("control opted into packet sizing")
		}
		return
	}
	p := e.paths[RelayA]
	defer releaseFrames(p.queue.frames)
	write := func(size int, lengths ...int) {
		t.Helper()
		if n, err := e.WriteTo(make([]byte, size), e.RemoteAddr()); n != size || err != nil {
			t.Fatal(n, err)
		}
		if p.queue.count != len(lengths) {
			t.Fatalf("got %d frames, expected %v", p.queue.count, lengths)
		}
		for _, want := range lengths {
			frame := p.queue.pop()
			packet, err := tunnelv1.NewPeerPacketAuth(e.config.Key).WithWholeRelay().Verify(frame.data)
			frame.buffer.release()
			if err != nil || len(packet.Payload) != want || packet.Path != RelayA {
				t.Fatal("wrong protected packet", err, len(packet.Payload), want)
			}
		}
	}
	if prefer == nil || prefer() != 1200 {
		t.Fatal("cold path skipped discovery")
	}
	write(1200, 1000, 200, 1200)
	write(1000, 1000)
	if prefer() != 1000 || !p.size.needed || p.pacer == nil {
		t.Fatal("small packet lost pacing or size discovery")
	}
	p.size.reply(p.size.challenge[:], time.Now(), e.PathTimeout())
	write(1000, 1000)
	if prefer() != 1200 {
		t.Fatal("full round trip did not restore the larger size")
	}
	write(1200, 1200)
	p.size.relay.tooLarge.Add(1)
	write(1200, 1000, 200)
	if prefer() != 1000 {
		t.Fatal("local size rejection retained a stale proof")
	}
	slot := p.revision.slot
	if err := slot.Install(relaySelectionCarrier(t, 0, RelayA, RelayUDP)); err != nil {
		t.Fatal(err)
	}
	p.refreshRevisionLocked()
	p.alive, p.ack = true, time.Now()
	write(1000, 1000, 1200)
	if err := slot.Install(relaySelectionCarrier(t, 0, RelayA, RelayWSS)); err != nil {
		t.Fatal(err)
	}
	p.refreshRevisionLocked()
	p.alive, p.ack = true, time.Now()
	write(1200, 1000, 200)
	if prefer() != 1000 || p.size != nil || p.pacer == nil {
		t.Fatal("WSS inherited UDP size state")
	}
	e.paths[Direct].alive, e.paths[Direct].ack = true, time.Now()
	if plan := e.planLocked(1000, 1); plan.index != Direct || prefer() != 1200 {
		t.Fatal("direct retained the relay limit")
	}
}

type sizingCarrier struct {
	*memoryCarrier
	small, fragments atomic.Int64
	lose             atomic.Bool
}

func (c *sizingCarrier) Send(ctx context.Context, b []byte) error {
	packet, err := tunnelv1.ParsePeerPacket(b)
	if err != nil {
		return err
	}
	if packet.Kind == tunnelv1.PeerData {
		if packet.Total > tunnelv1.PeerFragmentBytes {
			c.fragments.Add(1)
		} else if packet.Total == tunnelv1.PeerFragmentBytes {
			c.small.Add(1)
			if c.lose.CompareAndSwap(true, false) {
				return nil
			}
		}
	}
	return c.memoryCarrier.Send(ctx, b)
}

func TestPacketSizeTrialRecoversOnOneStream(t *testing.T) {
	if !*packetSizeTrial {
		t.Skip("requires the size preference")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionPacketPair(t, ctx)
	left, right := memoryPair()
	carriers := [2]*sizingCarrier{{memoryCarrier: left}, {memoryCarrier: right}}
	for i, c := range carriers {
		if err := p.slots[i][RelayB].Install(nil); err != nil {
			t.Fatal(err)
		}
		if err := p.slots[i][RelayA].Install(c); err != nil {
			t.Fatal(err)
		}
	}
	p.connect(t, ctx, 1)
	a, err := p.sessions[0].OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	b, err := p.sessions[1].AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(b, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	for i, c := range carriers {
		if i == 1 {
			a, b = b, a
		}
		payload := bytes.Repeat([]byte{1, 2, 3, byte(i)}, 32<<10)
		c.lose.Store(true)
		if _, err := a.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := a.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(b)
		if err != nil || !bytes.Equal(got, payload) || c.lose.Load() || c.small.Load() < 100 {
			t.Fatal("lost data, EOF or small packet coverage", i, err, len(got), c.small.Load())
		}
	}
	if carriers[0].fragments.Load() == 0 {
		t.Fatal("Initial bypassed fragmentation")
	}
}
