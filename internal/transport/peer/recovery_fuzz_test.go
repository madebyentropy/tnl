//go:build !js || !wasm

package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

// a probe remains fresh through its timeout. consent ends at its deadline,
// even if probes are still arriving. exercise both clocks on the same path.
func FuzzPeerPathSelection(f *testing.F) {
	for _, delta := range []int16{-1, 0, 1} {
		f.Add(delta, int16(0), false)
		f.Add(delta, int16(1), true)
	}
	f.Fuzz(func(t *testing.T, delta, skew int16, stop bool) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var paused atomic.Bool
			var consent connectivityConsent
			left, right := memoryPair()
			p := newSessionPacketPairConfig(t, ctx, func(_ int, c *Config) {
				c.Direct, c.PathSelection = NewCarrierSlot(), pathselection.PreferDirect
			})
			age := p.packets[0].ProbeInterval() * 3
			timeout := p.packets[0].PathTimeout()
			deadline := time.Now().Add(age + timeout + time.Duration(skew)*time.Microsecond)
			consent.until.Store(&deadline)
			for i, link := range []*memoryCarrier{left, right} {
				e := p.packets[i]
				binding, _ := e.CurrentBinding()
				if err := e.InstallDirect(binding, droppingDirectCarrier{link, &paused}, consent.valid); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(age)
			synctest.Wait()
			paused.Store(true)
			e := p.packets[0]
			if !e.PathHealthy(Direct) {
				t.Fatal("missing initial direct evidence")
			}
			e.mu.Lock()
			expiry := e.paths[Direct].ack.Add(timeout)
			e.mu.Unlock()
			time.Sleep(time.Until(expiry) + time.Duration(delta)*time.Microsecond)
			synctest.Wait()
			want := !time.Now().After(expiry) && time.Now().Before(deadline)
			if e.PathHealthy(Direct) != want {
				t.Fatalf("direct eligibility at probe offset %d, consent offset %d", delta, skew)
			}
			paused.Store(false)
			if stop {
				go cancel()
			}
			time.Sleep(timeout * 2)
			synctest.Wait()
			// a delayed observation cannot revive a retired attempt.
			consent.until.Store(new(time.Now().Add(timeout)))
			if !stop && consent.valid() {
				t.Fatal("retired consent revived")
			}
			got, ok := e.ObserveDelivery()
			if ok == stop || ok && got.Path == Direct {
				t.Fatal("expired or cancelled path selected", got, ok)
			}
		})
	})
}

// each event submits a fragment, duplicates one, or retires the physical
// carrier. delayed input may not cross a replacement or emit a second packet.
func FuzzPeerPacketDelivery(f *testing.F) {
	f.Add([]byte{0, 0, 1, 1, 128, 0, 1, 3, 2})
	f.Add([]byte{3, 128, 2, 5, 4, 3})
	f.Fuzz(func(t *testing.T, events []byte) {
		synctest.Test(t, func(t *testing.T) {
			slot := NewCarrierSlot()
			key := [32]byte{1}
			e, err := New(t.Context(), Config{Key: key, Role: 1, Paths: [2]Carrier{slot, NewCarrierSlot()}})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			var sender *memoryCarrier
			var pieces [16]byte
			var delivered [16]bool
			for _, event := range append([]byte{128}, events[:min(len(events), 64)]...) {
				if event&128 != 0 {
					receiver, next := memoryPair()
					defer next.Close()
					if err := slot.Install(receiver); err != nil {
						t.Fatal(err)
					}
					sender = next
					clear(pieces[:])
					continue
				}
				id, fragment := (event>>1)%16, event&1
				payload := bytes.Repeat([]byte{id, id + 1}, tunnelv1.MaxPeerPacketBytes/2)
				parts := [2][]byte{payload[:tunnelv1.PeerFragmentBytes], payload[tunnelv1.PeerFragmentBytes:]}
				frame := signedPacket(t, PairBinding{Key: key, Path: RelayA}, tunnelv1.PeerPacket{
					Kind: tunnelv1.PeerData, Sequence: uint64(id) + 1, Total: uint16(len(payload)), Fragment: fragment, Payload: parts[fragment]})
				if err := sender.Send(t.Context(), frame); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				pieces[id] |= 1 << fragment
				if pieces[id] == 3 && !delivered[id] {
					directRead(t, e, string(payload))
					delivered[id] = true
				}
				if len(e.input) != 0 {
					t.Fatal("duplicate or mixed-carrier packet", id)
				}
			}
		})
	})
}

func FuzzPeerIdleRecovery(f *testing.F) {
	for _, ms := range []int16{-800, -1, 0, 1, 500} {
		f.Add(ms, false)
	}
	f.Fuzz(func(t *testing.T, offset int16, reverse bool) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p := newSessionPacketPair(t, ctx)
			cfg, err := (muxsession.QUICResources{Streams: 1, ControlStreams: 1, ReceiveBytes: 1 << 20}).QUICConfig()
			if err != nil {
				t.Fatal(err)
			}
			cfg.MaxIdleTimeout = time.Second
			p.connectConfig(t, ctx, cfg)
			writer, err := p.sessions[0].OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			if _, err := writer.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			reader, err := p.sessions[1].AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			var b [1]byte
			if _, err := io.ReadFull(reader, b[:]); err != nil || b[0] != 1 {
				t.Fatal("initial delivery", b, err)
			}
			synctest.Wait()
			for _, side := range p.slots {
				for _, slot := range side {
					if err := slot.Install(nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			loss := cfg.MaxIdleTimeout + time.Duration(offset%950)*time.Millisecond
			time.Sleep(loss)
			synctest.Wait()
			expired := p.sessions[0].Err() != nil || p.sessions[1].Err() != nil
			if loss < cfg.MaxIdleTimeout/2 && expired {
				t.Fatal("short interruption ended the session")
			}
			slot := RelayA
			if reverse {
				slot = RelayB
			}
			p.install(t, slot)
			time.Sleep(2 * p.packets[0].ProbeInterval())
			synctest.Wait()
			// QUIC measures idle time from packet activity, not from slot
			// removal. near the edge permit either a reply or an idle close.
			_, err = writer.Write([]byte{2})
			if err == nil {
				_, err = io.ReadFull(reader, b[:])
			}
			if err == nil {
				if expired || loss > 1500*time.Millisecond || b[0] != 2 {
					t.Fatal("stale or incorrect delivery", loss, b)
				}
				return
			}
			var idle *quic.IdleTimeoutError
			if loss < cfg.MaxIdleTimeout/2 || !errors.As(err, &idle) {
				t.Fatal("unexpected loss of retained stream", loss, err)
			}
		})
	})
}
