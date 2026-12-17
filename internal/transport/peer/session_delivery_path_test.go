//go:build !js || !wasm

package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil/transporttest"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

func sessionDeliveryPaths(t *testing.T, ctx context.Context, modes [2]pathselection.Mode) (*sessionTestPair, [2]*connectivityGate) {
	t.Helper()
	binding := ConnectivityBinding{Revision: BindingRevision{PairID: "ipp_1234567890123456789012", Generation: 1}, DeliveryID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	p := newSessionPacketPairConfig(t, ctx, func(side int, config *Config) {
		config.Binding, config.Direct, config.PathSelection = binding.Revision, NewCarrierSlot(), modes[side]
		config.ProbeInterval, config.PathTimeout = 0, 0
	})
	for side := range 2 {
		if err := p.slots[side][RelayB].Install(nil); err != nil {
			t.Fatal(err)
		}
	}
	raw := p.connect(t, ctx, 8)
	var gates [2]*connectivityGate
	var owners [2]*Connectivity
	packets := transporttest.Packets(t, 2)
	for side := range 2 {
		gates[side] = &connectivityGate{PacketConn: packets[side]}
		socket, err := ListenSocketPacket(ctx, gates[side])
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		owners[side] = NewConnectivity(socket, raw[side], p.packets[side], side == 0, ConnectivityOptions{IncludeLoopback: true}, nil)
		owners[side].SetBinding(binding)
	}
	life, stop := context.WithCancel(ctx)
	var workers sync.WaitGroup
	for _, owner := range owners {
		workers.Go(func() { _ = owner.Serve(life) })
	}
	t.Cleanup(func() { stop(); workers.Wait() })
	return p, gates
}

func TestPeerSessionDeliveryRetainsStreamAcrossDirectFallback(t *testing.T) {
	for _, mode := range []pathselection.Mode{pathselection.Auto, pathselection.PreferDirect} {
		transporttest.RunSimulated(t, string(mode), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			p, gates := sessionDeliveryPaths(t, ctx, [2]pathselection.Mode{mode, mode})
			connections := deliveryTestConns(t, ctx, p)
			check := func(message string) {
				t.Helper()
				for side := range 2 {
					if _, err := io.WriteString(connections[side], message); err != nil {
						t.Fatal(err)
					}
					got := make([]byte, len(message))
					if _, err := io.ReadFull(connections[1-side], got); err != nil || string(got) != message {
						t.Fatal("retained stream", string(got), err)
					}
				}
			}
			check("before direct")
			awaitPath(t, ctx, p.packets[0], p.packets[1], Direct)
			check("on direct")
			for _, gate := range gates {
				gate.dropDirect.Store(true)
			}
			awaitPath(t, ctx, p.packets[0], p.packets[1], RelayA)
			check("same stream after direct loss")
			if err := connections[0].CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(connections[1]); len(got) != 0 || err != nil {
				t.Fatal("lost half-close after fallback", len(got), err)
			}
			if _, err := io.WriteString(connections[1], "reply"); err != nil {
				t.Fatal(err)
			}
			var reply [5]byte
			if _, err := io.ReadFull(connections[0], reply[:]); err != nil || string(reply[:]) != "reply" {
				t.Fatal("reverse after half-close", string(reply[:]), err)
			}
		})
	}
}

func TestPeerSessionDeliverySelectsQualityIndependently(t *testing.T) {
	synctest.Test(t, testPeerSessionDeliveryQuality)
}

func testPeerSessionDeliveryQuality(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	p, gates := sessionDeliveryPaths(t, ctx, [2]pathselection.Mode{pathselection.Auto, pathselection.PreferDirect})
	connections := deliveryTestConns(t, ctx, p)
	awaitPath(t, ctx, p.packets[0], p.packets[1], Direct)
	for _, gate := range gates {
		gate.directDelay.Store(int64(80 * time.Millisecond))
	}
	awaitDirectCondition(t, ctx, func() bool {
		return p.packets[0].ActivePath() == RelayA && p.packets[0].PathHealthy(Direct)
	})
	if p.packets[1].ActivePath() != Direct || !p.packets[1].PathHealthy(Direct) {
		t.Fatal("ingress policy retuned publisher selection or removed healthy UDP")
	}
	for side := range 2 {
		if _, err := io.WriteString(connections[side], "same stream"); err != nil {
			t.Fatal(err)
		}
		var got [11]byte
		if _, err := io.ReadFull(connections[1-side], got[:]); err != nil || string(got[:]) != "same stream" {
			t.Fatal("quality switch changed the stream", string(got[:]), err)
		}
	}
}

func TestPeerSessionDeliveryDirectCloseDeliversFinalBytes(t *testing.T) {
	synctest.Test(t, testPeerSessionDirectClose)
}

func testPeerSessionDirectClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p, gates := sessionDeliveryPaths(t, ctx, [2]pathselection.Mode{})
	connections := deliveryTestConns(t, ctx, p)
	awaitPath(t, ctx, p.packets[0], p.packets[1], Direct)
	payload := bytes.Repeat([]byte("final application bytes\n"), 10000)
	result := make(chan error, 1)
	go func() {
		_, err := connections[1].Write(payload)
		result <- errors.Join(err, connections[1].Close())
	}()
	if got, err := io.ReadAll(connections[0]); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("direct close lost final bytes", len(got), err)
	}
	// the publisher's full close does not wait for visitor TCP FIN.
	if err := <-result; err != nil {
		t.Fatal("publisher waited for visitor half-close", err)
	}
	if err := connections[0].Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := connections[0].Write([]byte("after close")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("closed visitor accepted a write", err)
	}
	// the signaling reader can wake before this last physical send completes.
	gates[0].directDelay.Store(int64(5 * time.Millisecond))
	if err := p.transports[0].CloseIdleSession(p.sessions[0], time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := p.packets[0].Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.sessions[1].Done():
		if err := p.sessions[1].Err(); !muxsession.NormalSessionCloseOnly(err) {
			t.Fatal("unexpected direct session termination", err)
		}
	case <-ctx.Done():
		t.Fatal("publisher waited for idle timeout after normal direct close")
	}
}

func TestPeerSessionDeliveryCloseDuringDirectLossDeliversFinalBytes(t *testing.T) {
	for _, mode := range []pathselection.Mode{pathselection.Auto, pathselection.PreferDirect} {
		transporttest.RunSimulated(t, string(mode), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			p, gates := sessionDeliveryPaths(t, ctx, [2]pathselection.Mode{mode, mode})
			connections := deliveryTestConns(t, ctx, p)
			sibling := deliveryTestConns(t, ctx, p)
			awaitPath(t, ctx, p.packets[0], p.packets[1], Direct)
			for _, gate := range gates {
				gate.dropDirect.Store(true)
			}
			// do not wait for failure detection before completing the response.
			payload := []byte("final response after direct path silently disappears")
			if n, err := connections[1].Write(payload); err != nil || n != len(payload) {
				t.Fatal("final write failed before close", n, err)
			}
			closed := make(chan error, 1)
			go func() { closed <- connections[1].Close() }()
			got, readErr := io.ReadAll(connections[0])
			closeErr := <-closed
			if !bytes.Equal(got, payload) || readErr != nil || closeErr != nil {
				t.Fatal("close interrupted final bytes before relay recovery", len(got), readErr, closeErr)
			}
			for side := range 2 {
				if _, err := io.WriteString(sibling[side], "still live"); err != nil {
					t.Fatal(err)
				}
				var got [10]byte
				if _, err := io.ReadFull(sibling[1-side], got[:]); err != nil || string(got[:]) != "still live" {
					t.Fatal("completion interrupted a sibling", string(got[:]), err)
				}
			}
		})
	}
}
