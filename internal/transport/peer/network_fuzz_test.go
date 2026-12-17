package peer

import (
	"bytes"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// each byte sets the three outbound and three return blackholes, then advances
// time. short steps let faults overlap before the previous probes expire.
func FuzzPeerNetworkChanges(f *testing.F) {
	const (
		a      = 1 << RelayA
		b      = 1 << RelayB
		direct = 1 << Direct
		settle = 3 << 6
	)
	f.Add([]byte{settle | direct, settle | direct | a, settle | a | b})
	f.Add([]byte{direct << 3, direct | a, settle | b<<3, settle})
	f.Add([]byte{0xff, settle | a | b, 0xff, settle | direct})
	f.Fuzz(func(t *testing.T, events []byte) {
		synctest.Test(t, func(t *testing.T) {
			var drop [2][deliveryPathCount]atomic.Bool
			var links [2][deliveryPathCount]Carrier
			for path := range deliveryPathCount {
				left, right := memoryPair()
				for side, c := range []*memoryCarrier{left, right} {
					links[side][path] = droppingDirectCarrier{c, &drop[side][path]}
				}
			}
			var ends [2]*Endpoint
			for side, carriers := range links {
				e, err := New(t.Context(), Config{Key: [32]byte{7}, Role: uint8(side),
					Paths: [2]Carrier{carriers[RelayA], carriers[RelayB]}, Direct: NewCarrierSlot()})
				if err != nil {
					t.Fatal(err)
				}
				defer e.Close()
				binding, _ := e.CurrentBinding()
				if err := e.InstallDirect(binding, carriers[Direct], testDirectConsent); err != nil {
					t.Fatal(err)
				}
				ends[side] = e
			}
			interval, expiry := ends[0].ProbeInterval(), ends[0].PathTimeout()
			durations := [...]time.Duration{interval / 2, interval, expiry, expiry + interval}
			// start and finish healthy. allow incomplete transitions between
			// them, but require evidence and real packet delivery after settling.
			steps := append([]byte{settle}, events[:min(len(events), 32)]...)
			for step, event := range append(steps, settle) {
				synctest.Wait()
				for side := range drop {
					for path := range drop[side] {
						drop[side][path].Store(event&(1<<(side*deliveryPathCount+path)) != 0)
					}
				}
				time.Sleep(durations[event>>6])
				synctest.Wait()
				if event < settle {
					continue
				}
				for side, sender := range ends {
					available := false
					for path := range deliveryPathCount {
						up := !drop[0][path].Load() && !drop[1][path].Load()
						if sender.PathHealthy(path) != up {
							t.Fatalf("step %d: side %d path %d expected healthy=%t", step, side, path, up)
						}
						available = available || up
					}
					selected, ok := sender.ObserveDelivery()
					if ok != available || ok && !sender.PathHealthy(selected.Path) {
						t.Fatalf("step %d: side %d selected path %d ready=%t, available=%t", step, side, selected.Path, ok, available)
					}
					if available {
						payload := bytes.Repeat([]byte{byte(step), byte(side)}, tunnelv1.MaxPeerPacketBytes/2)
						if _, err := sender.WriteTo(payload, sender.RemoteAddr()); err != nil {
							t.Fatal(err)
						}
						directRead(t, ends[1-side], string(payload))
					}
				}
			}
		})
	})
}
