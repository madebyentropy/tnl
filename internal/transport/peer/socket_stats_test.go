//go:build !js || !wasm

package peer

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

type socketDropObserver struct {
	*socketQueueDrops
	dropped chan struct{}
	once    sync.Once
}

func (o *socketDropObserver) RecordEvent(event qlogwriter.Event) {
	o.socketQueueDrops.RecordEvent(event)
	if o.nonQUIC.Load() != 0 {
		o.once.Do(func() { close(o.dropped) })
	}
}

func TestSocketStatsObserveRealNonQUICQueueExhaustion(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	socket := &Socket{mux: &socketICEMux{}}
	observer := &socketDropObserver{socketQueueDrops: &socket.drops, dropped: make(chan struct{})}
	transport := &quic.Transport{Conn: packet, Tracer: observer}
	defer transport.Close()
	sender, err := net.Dial("udp4", packet.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	// ReadNonQUICPacket initializes dispatch before selecting its context.
	// cancel that first read so no consumer can race the bounded queue sweep.
	initialize, finish := context.WithCancel(ctx)
	finish()
	var b [1]byte
	if _, _, err := transport.ReadNonQUICPacket(initialize, b[:]); !errors.Is(err, context.Canceled) {
		t.Fatal("non-QUIC dispatch initialization did not honor cancellation", err)
	}
	for range 256 {
		if _, err := sender.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-observer.dropped:
	case <-ctx.Done():
		t.Fatal("queue exhaustion was not observed", ctx.Err())
	}
	if got := socket.Stats(); got.NonQUICQueueDrops == 0 || got.ICEQueueDrops != 0 {
		t.Fatal("socket counters misattributed receive-queue exhaustion", got)
	}
}

func TestSocketStatsIgnoreOtherTransportEvents(t *testing.T) {
	socket := socketFixture(t, t.Context(), "127.0.0.1:0")
	if socket.transport.Tracer != &socket.drops {
		t.Fatal("the physical socket transport did not own its drop counter")
	}
	for _, event := range []qlogwriter.Event{
		qlog.PacketDropped{},
		qlog.PacketSent{},
		qlog.PacketDropped{Trigger: qlog.PacketDropDOSPrevention},
		qlog.PacketReceived{},
		qlog.PacketDropped{Trigger: qlog.PacketDropDOSPrevention},
	} {
		socket.drops.RecordEvent(event)
	}
	before := socket.Stats()
	if before != (SocketStats{NonQUICQueueDrops: 2}) {
		t.Fatal("drop counter retained unrelated events", before)
	}
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	if after := socket.Stats(); after != before {
		t.Fatal("socket shutdown reset its diagnostics", before, after)
	}
}
