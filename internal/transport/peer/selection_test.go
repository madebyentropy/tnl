package peer

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func selectionEndpoint(t *testing.T, mode pathselection.Mode, now time.Time) *Endpoint {
	t.Helper()
	slot := NewCarrierSlot()
	carrier, remote := memoryPair()
	t.Cleanup(func() { _ = slot.Close(); _ = remote.Close() })
	if err := slot.install(carrier, testDirectConsent); err != nil {
		t.Fatal(err)
	}
	e := &Endpoint{ctx: t.Context(), active: Direct, challenger: -1, bindingActive: true,
		binding: testBinding(1), config: Config{Key: [32]byte{7}, Direct: slot, PathSelection: mode,
			ProbeInterval: 100 * time.Millisecond, PathTimeout: time.Second}}
	for index := range e.paths {
		e.paths[index] = &path{alive: true, ack: now, queue: newFrameQueue(packetQueue)}
	}
	e.paths[Direct].carrier, e.paths[Direct].revision = slot, slot.Generation()
	return e
}

func qualityRTT(p *path, now time.Time, rtt time.Duration) {
	for range qualityMinimum {
		p.quality.record(qualitySample{at: now, rtt: rtt})
	}
}

func chooseFresh(e *Endpoint, now time.Time) {
	for _, p := range e.paths {
		if p != nil && p.alive {
			p.ack = now
		}
	}
	e.chooseAtLocked(now)
}

func relaySelectionCarrier(t *testing.T, role uint8, index int, kind PacketCarrier) Carrier {
	t.Helper()
	if kind == RelayWSS {
		pair := &StreamPair{owner: &SharedStreams{}, done: make(chan struct{}), pending: make(chan *SharedStreamCarrier, 1)}
		c := pair.Carrier(role == 0)
		return WithCarrierClose(c, c.Close)
	}
	owner, err := NewSharedDatagrams(t.Context(), &recordingDatagrams{sent: make(chan []byte, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	left, right := sharedBinding(t, byte(index+1), uint8(index))
	c, err := owner.Register([2]PairBinding{left, right}[role])
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func relaySelectionEndpoint(t *testing.T, role uint8, now time.Time, kind PacketCarrier) *Endpoint {
	t.Helper()
	e := selectionEndpoint(t, pathselection.Auto, now)
	e.config.Role = role
	e.paths[Direct].alive = false
	for i := range relayPathCount {
		c := relaySelectionCarrier(t, role, i, kind)
		slot := NewCarrierSlot()
		t.Cleanup(func() { _ = slot.Close() })
		if err := slot.Install(c); err != nil {
			t.Fatal(err)
		}
		p := e.paths[i]
		p.carrier, p.revision = slot, slot.Generation()
	}
	return e
}

func TestUDPRelayOpeningProbeRequiresPublisherRoundTrip(t *testing.T) {
	testRelayOpeningProbe(t, RelayUDP)
}

func TestWSSRelayOpeningProbeRequiresPublisherRoundTrip(t *testing.T) {
	testRelayOpeningProbe(t, RelayWSS)
}

func testRelayOpeningProbe(t *testing.T, carrier PacketCarrier) {
	t.Helper()
	now := time.Now()
	e := relaySelectionEndpoint(t, 1, now, carrier)
	p := e.paths[RelayB]
	p.alive, p.ack = false, time.Time{}
	auth := tunnelv1.NewPeerPacketAuth(e.config.Key)
	receive := func(kind tunnelv1.PeerPacketKind, seq uint64, challenge []byte) {
		t.Helper()
		raw, err := auth.Sign(tunnelv1.PeerPacket{Kind: kind, Path: RelayB, Sequence: seq, BindingGeneration: 1, Total: 16, Payload: challenge})
		if err != nil {
			t.Fatal(err)
		}
		e.receiveTurn(RelayB, p, []ForwardDatagram{{Data: raw}}, p.revision, auth)
	}
	// the publisher's initial challenge went out before the connector joined.
	e.probeLocked(RelayB, now)
	lost := p.queue.pop()
	lost.buffer.release()
	p.quality.start(lost.probe, now)
	receive(tunnelv1.PeerProbe, 1, make([]byte, 16))
	receive(tunnelv1.PeerProbe, 2, make([]byte, 16))
	if p.queue.count != 3 || e.ActivePath() != RelayA {
		t.Fatal("expected two replies and just one fresh challenge on an unproved path")
	}
	reply, challenge, second := p.queue.pop(), p.queue.pop(), p.queue.pop()
	defer reply.buffer.release()
	defer challenge.buffer.release()
	defer second.buffer.release()
	packet, err := auth.Verify(challenge.data)
	if err != nil || reply.kind != tunnelv1.PeerProbeReply || second.kind != tunnelv1.PeerProbeReply ||
		packet.Kind != tunnelv1.PeerProbe || packet.Sequence == lost.probe || !p.quality.start(challenge.probe, time.Now()) {
		t.Fatal("opening probe did not get an independent challenge", err)
	}
	receive(tunnelv1.PeerProbeReply, 3, packet.Payload)
	if e.ActivePath() != RelayB || p.stats.ProbeReplies != 1 || p.queue.count != 0 {
		t.Fatal("publisher did not select the newly proved relay")
	}
	// a replacement needs its own proof. a delayed reply from the old
	// registration cannot supply it or suppress the new opening challenge.
	old := p.revision
	if err := old.slot.Install(relaySelectionCarrier(t, 1, RelayB, carrier)); err != nil {
		t.Fatal(err)
	}
	p.refreshRevisionLocked()
	receive(tunnelv1.PeerProbeReply, 4, packet.Payload)
	if e.PathHealthy(RelayB) {
		t.Fatal("replacement inherited an old round trip")
	}
	receive(tunnelv1.PeerProbe, 5, make([]byte, 16))
	if p.queue.count != 2 {
		t.Fatal("replacement did not issue a new challenge")
	}
	for _, kind := range []tunnelv1.PeerPacketKind{tunnelv1.PeerProbeReply, tunnelv1.PeerProbe} {
		frame := p.queue.pop()
		frame.buffer.release()
		if frame.revision == old || frame.revision != p.revision || frame.kind != kind {
			t.Fatal("opening handshake escaped its registration")
		}
	}
}

func TestUDPRelayPreferenceRequiresBothUDPPathsAndAuto(t *testing.T) {
	for mixed := range relayPathCount {
		now := time.Now()
		e := relaySelectionEndpoint(t, 1, now, RelayUDP)
		e.config.PathSelection = pathselection.PreferDirect
		if e.ActivePath() != RelayA {
			t.Fatal("prefer-direct changed relay preference")
		}
		e.config.PathSelection = pathselection.Auto
		e.paths[Direct].alive = true
		if e.ActivePath() != Direct {
			t.Fatal("initial relay preference displaced healthy direct delivery")
		}
		e.paths[Direct].alive = false
		p := e.paths[mixed]
		if err := p.revision.slot.Install(relaySelectionCarrier(t, 1, mixed, RelayWSS)); err != nil {
			t.Fatal(err)
		}
		p.refreshRevisionLocked()
		p.alive, p.ack = true, now
		if e.ActivePath() != RelayA {
			t.Fatalf("preferred relay B with a stream on relay %d", mixed)
		}
	}
}

func TestAutoStartsUDPRelayDirectionsApartUntilQualityDecides(t *testing.T) {
	testAutoStartsRelayDirectionsApart(t, RelayUDP)
}

func TestAutoStartsWSSRelayDirectionsApartUntilQualityDecides(t *testing.T) {
	testAutoStartsRelayDirectionsApart(t, RelayWSS)
}

func testAutoStartsRelayDirectionsApart(t *testing.T, carrier PacketCarrier) {
	t.Helper()
	now := time.Now()
	for role := range uint8(2) {
		e := relaySelectionEndpoint(t, role, now, carrier)
		e.config.PathSelection = pathselection.PreferDirect
		if e.ActivePath() != RelayA {
			t.Fatal("prefer-direct changed relay preference")
		}
		e.config.PathSelection = pathselection.Auto
		e.paths[Direct].alive = true
		if e.ActivePath() != Direct {
			t.Fatal("initial relay preference displaced healthy direct delivery")
		}
		e.paths[Direct].alive = false
		e.chooseAtLocked(now)
		if e.active != int(role) {
			t.Fatalf("role %d chose relay %d", role, e.active)
		}
		for i := range relayPathCount {
			e.paths[i].alive = false
			e.chooseAtLocked(now)
			if e.active != 1-i {
				t.Fatalf("role %d kept failed relay %d", role, i)
			}
			e.paths[i].alive = true
		}
		e.chooseAtLocked(now)
		qualityRTT(e.paths[role], now, 100*time.Millisecond)
		qualityRTT(e.paths[1-role], now, time.Millisecond)
		e.chooseAtLocked(now)
		if e.active != int(role) {
			t.Fatal("one sample bypassed hold-down")
		}
		chooseFresh(e, now.Add(5*e.config.ProbeInterval))
		if e.active != int(1-role) {
			t.Fatal("initial preference overrode sustained quality")
		}
	}
}

func TestRelaySelectionUsesFreshSiblingBeforeTimeout(t *testing.T) {
	t.Run("udp", func(t *testing.T) { testFreshSiblingBeforeTimeout(t, RelayUDP) })
	t.Run("wss", func(t *testing.T) { testFreshSiblingBeforeTimeout(t, RelayWSS) })
}

func testFreshSiblingBeforeTimeout(t *testing.T, carrier PacketCarrier) {
	t.Helper()
	for _, role := range []uint8{0, 1} {
		start := time.Now()
		e := relaySelectionEndpoint(t, role, start, carrier)
		e.config.ProbeInterval, e.config.PathTimeout = time.Second, 3*time.Second
		e.chooseAtLocked(start)
		p, other := e.paths[role], e.paths[1-role]
		at := start.Add(2400 * time.Millisecond)
		p.stats.RTT = time.Millisecond
		p.quality.probes[0] = pathProbe{sequence: 1, challenge: [16]byte{1}, sent: start.Add(time.Second)}
		p.quality.probes[1] = pathProbe{sequence: 2, challenge: [16]byte{2}, queued: start.Add(2 * time.Second)}
		other.ack = start.Add(2 * time.Second)
		e.chooseAtLocked(at)
		if e.active != int(role) {
			t.Fatal("a queued probe or one missing reply displaced the preferred relay")
		}
		p.quality.probes[1].sent = at.Add(-10 * time.Millisecond)
		e.chooseAtLocked(at)
		if e.active != int(role) {
			t.Fatal("the second probe had no time to return")
		}
		p.quality.probes[1].sent = p.quality.probes[1].queued
		p.stats.RTT = 300 * time.Millisecond
		e.chooseAtLocked(at)
		if e.active != int(role) {
			t.Fatal("a slow path lost preference within two round trips")
		}
		p.stats.RTT = time.Millisecond
		other.stats.RTT = 1500 * time.Millisecond
		e.chooseAtLocked(at)
		if e.active != int(role) {
			t.Fatal("a delayed sibling reply counted as fresh proof")
		}
		other.stats.RTT = time.Millisecond
		e.chooseAtLocked(at)
		if e.active != 1-int(role) || !e.healthyLocked(int(role), at) || p.stats.UnansweredProbes != 0 {
			t.Fatal("expected provisional failover without expiring the path or its probes")
		}
		e.chooseAtLocked(at.Add(time.Millisecond))
		if e.active != 1-int(role) {
			t.Fatal("initial preference undid failover before a new reply")
		}
		other.alive = false
		e.chooseAtLocked(at)
		if e.active != int(role) {
			t.Fatal("unavailable sibling displaced the last usable path")
		}
		other.alive = true
		e.chooseAtLocked(at)
		challenge := p.quality.probes[0].challenge
		reply := tunnelv1.PeerPacket{BindingGeneration: 1, Payload: challenge[:]}
		e.probeReplyLocked(int(role), reply, p.revision, []byte("late reply"), at.Add(time.Millisecond))
		if e.active != int(role) || p.stats.ProbeReplies != 1 || p.stats.UnansweredProbes != 0 {
			t.Fatal("a late reply did not restore eligibility")
		}
	}
}

func TestRelaySelectionNeedsCurrentSiblingProofDuringHoldDown(t *testing.T) {
	t.Run("udp", func(t *testing.T) { testSiblingProofDuringHoldDown(t, RelayUDP) })
	t.Run("wss", func(t *testing.T) { testSiblingProofDuringHoldDown(t, RelayWSS) })
}

func testSiblingProofDuringHoldDown(t *testing.T, carrier PacketCarrier) {
	t.Helper()
	start := time.Now()
	e := relaySelectionEndpoint(t, 1, start, carrier)
	e.config.ProbeInterval, e.config.PathTimeout = time.Second, 5*time.Second
	p, other := e.paths[RelayB], e.paths[RelayA]
	qualityRTT(p, start, time.Millisecond)
	qualityRTT(other, start, 20*time.Millisecond)
	e.active, e.selectedAt = RelayB, start
	p.quality.probes[0] = pathProbe{sequence: 1, sent: start.Add(time.Second)}
	p.quality.probes[1] = pathProbe{sequence: 2, sent: start.Add(2 * time.Second)}
	other.ack = start.Add(3 * time.Second)
	e.chooseAtLocked(other.ack)
	if e.active != RelayB {
		t.Fatal("left a mature path before its final probe period")
	}
	now := start.Add(4500 * time.Millisecond)
	e.chooseAtLocked(now)
	if e.active != RelayB {
		t.Fatal("both relays stopped replying, but the old sibling proof won")
	}
	other.ack = now
	e.chooseAtLocked(now)
	if e.active != RelayA {
		t.Fatal("hold-down delayed delivery on the responding relay")
	}
	if err := other.revision.slot.Install(relaySelectionCarrier(t, 1, RelayA, carrier)); err != nil {
		t.Fatal(err)
	}
	e.chooseAtLocked(now)
	if e.active != RelayB || other.alive {
		t.Fatal("replacement inherited a sibling's round trip")
	}
	e.paths[Direct].alive, e.paths[Direct].ack = true, now
	e.config.PathSelection = pathselection.PreferDirect
	e.chooseAtLocked(now)
	if e.active != Direct {
		t.Fatal("provisional selection displaced preferred direct delivery")
	}
}

func TestLastSelectedPathDoesNotRunSelection(t *testing.T) {
	e := selectionEndpoint(t, pathselection.Auto, time.Now())
	e.paths[Direct].failed = true
	if e.LastSelectedPath() != Direct || e.active != Direct {
		t.Fatal("diagnostic sampling changed outgoing selection")
	}
	if e.ActivePath() != RelayA {
		t.Fatal("outgoing selection did not leave the failed direct path")
	}
}

func TestQualitySelectsSustainedBetterDelivery(t *testing.T) {
	for _, test := range []struct {
		name string
		mode pathselection.Mode
		rtts [deliveryPathCount]time.Duration
		want int
	}{
		{"slow direct", pathselection.Auto, [3]time.Duration{20, 40, 120}, RelayA},
		{"better second relay", pathselection.Auto, [3]time.Duration{80, 20, 120}, RelayB},
		{"direct still best", pathselection.Auto, [3]time.Duration{80, 60, 10}, Direct},
		{"small difference", pathselection.Auto, [3]time.Duration{18, 19, 20}, Direct},
		{"opt out", pathselection.PreferDirect, [3]time.Duration{20, 40, 120}, Direct},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now()
			e := selectionEndpoint(t, test.mode, now)
			for index, rtt := range test.rtts {
				qualityRTT(e.paths[index], now, rtt*time.Millisecond)
			}
			chooseFresh(e, now)
			if e.active != Direct {
				t.Fatal("a single observation changed delivery")
			}
			chooseFresh(e, now.Add(200*time.Millisecond))
			if e.active != Direct {
				t.Fatal("delivery changed before sustained improvement")
			}
			chooseFresh(e, now.Add(300*time.Millisecond))
			if e.active != test.want {
				t.Fatal("wrong outgoing delivery", e.active, test.want)
			}
			// selection does not retire the healthy, consenting direct carrier.
			if !e.directHealthyLocked(now.Add(300 * time.Millisecond)) {
				t.Fatal("relay selection removed direct availability")
			}
		})
	}
}

func TestQualityFailureBypassesHoldDownInBothModes(t *testing.T) {
	for _, mode := range []pathselection.Mode{pathselection.Auto, pathselection.PreferDirect} {
		t.Run(string(mode), func(t *testing.T) {
			now := time.Now()
			e := selectionEndpoint(t, mode, now)
			e.selectedAt = now
			for index, rtt := range []time.Duration{20, 40, 100} {
				qualityRTT(e.paths[index], now, rtt*time.Millisecond)
			}
			e.paths[Direct].failed = true
			chooseFresh(e, now)
			if e.active != RelayA {
				t.Fatal("failure waited for hold-down")
			}
			e.paths[RelayA].failed = true
			chooseFresh(e, now)
			if e.active != RelayB {
				t.Fatal("second failure waited for hold-down")
			}
		})
	}
}

func TestQualityShortBurstsKeepFasterDirectDelivery(t *testing.T) {
	now := time.Now()
	e := selectionEndpoint(t, pathselection.Auto, now)
	e.config.ProbeInterval, e.config.PathTimeout = time.Second, 3*time.Second
	for index, rtt := range []time.Duration{24, 26, 1} {
		qualityRTT(e.paths[index], now, rtt*time.Millisecond)
	}
	p := e.paths[Direct]
	for i := range 8 {
		at := now.Add(time.Duration(i) * time.Second)
		p.quality.pressure = queuePressure{drained: at, delay: 2 * time.Millisecond}
		chooseFresh(e, at)
		if e.active != Direct {
			t.Fatalf("brief queue pressure switched healthy direct delivery to relay %d", e.active)
		}
	}
}

func TestQualityOneDelayedProbeDoesNotSustainAChallenger(t *testing.T) {
	for _, active := range []int{Direct, RelayA} {
		now := time.Now()
		e := selectionEndpoint(t, pathselection.Auto, now)
		e.active = active
		e.config.ProbeInterval, e.config.PathTimeout = time.Second, 3*time.Second
		// fill the history, then delay one reply without losing any probes.
		// the slow reply affects both adjacent jitter measurements.
		for i := -qualityWindow; i <= 6; i++ {
			at := now.Add(time.Duration(i) * time.Second)
			for index, p := range e.paths {
				rtt := 4 * time.Millisecond
				if index == active {
					rtt = time.Millisecond
					if i == 0 {
						rtt = 100 * time.Millisecond
					}
				}
				p.quality.record(qualitySample{at: at, rtt: rtt})
			}
			if i >= 0 {
				chooseFresh(e, at)
				if e.active != active {
					t.Fatalf("path %d lost to %d after %d fast replies", active, e.active, i)
				}
			}
		}
	}
}

func TestQualityRecentFastRepliesDoNotEraseLoss(t *testing.T) {
	now := time.Now()
	e := selectionEndpoint(t, pathselection.Auto, now)
	for index, rtt := range []time.Duration{20, 40, 1} {
		qualityRTT(e.paths[index], now, rtt*time.Millisecond)
	}
	p := e.paths[Direct]
	p.quality.record(qualitySample{at: now, missedSend: now})
	chooseFresh(e, now)
	for i := 1; i <= 3; i++ {
		at := now.Add(time.Duration(i) * e.config.ProbeInterval)
		p.quality.record(qualitySample{at: at, rtt: time.Millisecond})
		chooseFresh(e, at)
	}
	if e.active != RelayA {
		t.Fatal("recent replies erased an unanswered probe from the selection window")
	}
}

func TestQualityProbeOvertakenBeforeExpiry(t *testing.T) {
	for _, active := range []int{Direct, RelayB} {
		for _, repeated := range []bool{false, true} {
			now := time.Now()
			e := selectionEndpoint(t, pathselection.Auto, now)
			e.active = active
			e.config.ProbeInterval, e.config.PathTimeout = time.Second, 3*time.Second
			if active == RelayB {
				e.paths[Direct].failed = true
			}
			p := e.paths[active]
			for i := -qualityWindow; i <= 9; i++ {
				at := now.Add(time.Duration(i) * time.Second)
				for index, path := range e.paths {
					path.quality.expire(at, e.config.PathTimeout, &path.stats)
					if index == active && (i == 0 || repeated && i == 3) {
						path.quality.probes[0] = pathProbe{sequence: uint64(i + 1), queued: at, sent: at}
						continue
					}
					rtt := 25 * time.Millisecond
					if index == active {
						rtt = 5 * time.Millisecond
					}
					path.quality.record(qualitySample{at: at, rtt: rtt})
					path.ack = at
				}
				if i >= 0 {
					e.chooseAtLocked(at)
				}
				if i == 5 {
					score, ok := p.quality.score(at, e.config.ProbeInterval, e.config.PathTimeout)
					if !ok || score.window != 5*time.Millisecond+e.config.PathTimeout/qualityWindow {
						t.Fatalf("lost the unanswered probe from the full window: %+v", score)
					}
				}
				if i < 6 && e.active != active {
					t.Fatalf("early switch from %d at %ds", active, i)
				}
			}
			want, misses := active, uint64(1)
			if repeated {
				want, misses = RelayA, 2
			}
			if e.active != want || p.stats.UnansweredProbes != misses {
				t.Fatalf("path %d with %d unanswered probes: selected %d, want %d; stats %+v", active, misses, e.active, want, p.stats)
			}
		}
	}
}

func TestQualityLateOlderProbeDoesNotProveRecovery(t *testing.T) {
	now := time.Now()
	var q pathQuality
	q.probes[0] = pathProbe{sequence: 2, queued: now, sent: now}
	// the first reply arrived after probe 2 left, but was sent before it.
	q.record(qualitySample{at: now.Add(time.Millisecond), rtt: 2 * time.Millisecond})
	for i := 1; i <= 3; i++ {
		q.record(qualitySample{at: now.Add(time.Duration(i) * time.Second), rtt: time.Millisecond})
	}
	at := now.Add(3 * time.Second)
	q.expire(at, 3*time.Second, &PathStats{})
	score, ok := q.score(at, time.Second, 3*time.Second)
	if !ok || score.recent != time.Millisecond+3*time.Second/5 {
		t.Fatalf("an older reply discounted the timeout: %+v", score)
	}
	at = at.Add(time.Second)
	q.record(qualitySample{at: at, rtt: time.Millisecond})
	score, ok = q.score(at, time.Second, 3*time.Second)
	if !ok || score.recent != time.Millisecond || score.window < 3*time.Second/6 {
		t.Fatalf("expected current recovery with loss in the full window: %+v", score)
	}
}

func TestQualitySustainedQueueDelayCanMoveDelivery(t *testing.T) {
	now := time.Now()
	e := selectionEndpoint(t, pathselection.Auto, now)
	for index, rtt := range []time.Duration{24, 26, 1} {
		qualityRTT(e.paths[index], now, rtt*time.Millisecond)
	}
	p := e.paths[Direct]
	for i := range 4 {
		at := now.Add(time.Duration(i) * e.config.ProbeInterval)
		p.quality.pressure = queuePressure{drained: at, delay: 40 * time.Millisecond}
		chooseFresh(e, at)
		if i < 3 && e.active != Direct {
			t.Fatal("transient local delay bypassed the challenger window")
		}
	}
	if e.active != RelayA || !p.alive || p.stats.UnansweredProbes != 0 {
		t.Fatal("sustained queue delay should favor the faster relay without failing direct")
	}
}

func TestQualityQueuePressureTracksProgressAndExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := selectionEndpoint(t, pathselection.Auto, time.Now())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.ctx = ctx
		p := e.paths[Direct]
		for range p.queue.capacity() {
			if _, err := e.WriteTo([]byte("burst"), e.RemoteAddr()); err != nil {
				t.Fatal(err)
			}
		}
		// stall the sender and overflow twice. the second drop must not
		// restart the first measurement or count as a lost network probe.
		for range 2 {
			e.probeLocked(Direct, time.Now())
			time.Sleep(20 * time.Millisecond)
		}
		if p.stats.QueueDrops != 2 || p.stats.UnansweredProbes != 0 {
			t.Fatalf("unexpected queue accounting: %+v", p.stats)
		}
		cost := func() time.Duration { return p.quality.pressure.cost(time.Now(), e.config.ProbeInterval) }
		if cost() != 40*time.Millisecond {
			t.Fatalf("wrong ongoing stall cost: %s", cost())
		}
		go e.sendLoop(Direct, p)
		synctest.Wait()
		if p.stats.SentFrames != packetQueue || cost() != 40*time.Millisecond {
			t.Fatalf("wrong cost after sending %d frames: %s", p.stats.SentFrames, cost())
		}
		time.Sleep(e.config.ProbeInterval)
		if cost() != 0 {
			t.Fatalf("old burst still cost %s", cost())
		}
	})
}

func TestQualityOverflowUsesMeasuredWaitOnce(t *testing.T) {
	now := time.Now()
	e := selectionEndpoint(t, pathselection.Auto, now)
	p := e.paths[Direct]
	for range qualityMinimum {
		p.quality.record(qualitySample{at: now, rtt: time.Millisecond, queue: 3 * time.Millisecond})
	}
	for range p.queue.capacity() {
		p.queue.publish([]queuedFrame{{}})
	}
	e.probeLocked(Direct, now)
	if p.stats.QueueDrops != 1 || p.stats.DroppedFrames != 1 || p.stats.UnansweredProbes != 0 {
		t.Fatalf("full queue lost its local accounting: %+v", p.stats)
	}
	for _, test := range []struct{ elapsed, want time.Duration }{{2, 4}, {10, 11}} {
		at := p.quality.pressure.started.Add(test.elapsed * time.Millisecond)
		for _, interval := range []time.Duration{100 * time.Millisecond, time.Second} {
			got, ok := p.quality.score(at, interval, 3*time.Second)
			if !ok || got.window != test.want*time.Millisecond || got.recent != got.window {
				t.Fatalf("after %d ms with probe interval %s, got %+v, want %d ms", test.elapsed, interval, got, test.want)
			}
		}
	}
}

func TestQualityTransientSpikeAndHoldDown(t *testing.T) {
	now := time.Now()
	e := selectionEndpoint(t, pathselection.Auto, now)
	for index, rtt := range []time.Duration{20, 40, 100} {
		qualityRTT(e.paths[index], now, rtt*time.Millisecond)
	}
	chooseFresh(e, now)
	// a brief reversal breaks the challenger streak rather than accumulating it.
	e.paths[Direct].quality = pathQuality{}
	qualityRTT(e.paths[Direct], now, time.Millisecond)
	chooseFresh(e, now.Add(100*time.Millisecond))
	e.paths[Direct].quality = pathQuality{}
	qualityRTT(e.paths[Direct], now, 100*time.Millisecond)
	chooseFresh(e, now.Add(200*time.Millisecond))
	chooseFresh(e, now.Add(400*time.Millisecond))
	if e.active != Direct {
		t.Fatal("a broken improvement streak changed paths")
	}
	chooseFresh(e, now.Add(500*time.Millisecond))
	if e.active != RelayA {
		t.Fatal("sustained improvement was ignored")
	}
	e.paths[Direct].quality = pathQuality{}
	qualityRTT(e.paths[Direct], now, time.Millisecond)
	chooseFresh(e, now.Add(600*time.Millisecond))
	chooseFresh(e, now.Add(900*time.Millisecond))
	if e.active != RelayA {
		t.Fatal("quality reversal bypassed the hold period")
	}
	chooseFresh(e, now.Add(time.Second))
	if e.active != Direct {
		t.Fatal("better direct path did not recover after hold period")
	}
}

func TestQualityScoresUnansweredProbesVariationAndLocalQueueSeparately(t *testing.T) {
	now := time.Now()
	var stable, missing, variable, queued, dropped path
	for _, p := range []*path{&stable, &missing, &queued, &dropped} {
		qualityRTT(p, now, 20*time.Millisecond)
	}
	missing.quality.record(qualitySample{at: now, missedSend: now})
	for _, rtt := range []time.Duration{1, 39, 1, 39} {
		variable.quality.record(qualitySample{at: now, rtt: rtt * time.Millisecond})
	}
	for i := range qualityMinimum {
		queued.quality.samples[i].queue = 30 * time.Millisecond
	}
	dropped.quality.pressure.drop(now.Add(-time.Millisecond), packetQueue)
	score := func(p *path) time.Duration {
		t.Helper()
		value, ready := p.quality.score(now, 100*time.Millisecond, time.Second)
		if !ready {
			t.Fatal("bounded samples did not produce a score")
		}
		return value.window
	}
	for _, p := range []*path{&missing, &variable, &queued, &dropped} {
		if score(p) <= score(&stable) {
			t.Fatal("degraded evidence did not affect delivery score")
		}
	}
	if dropped.stats.UnansweredProbes != 0 || queued.stats.UnansweredProbes != 0 {
		t.Fatal("local pressure was labeled network loss")
	}
	if _, ready := stable.quality.score(now.Add(time.Minute), 100*time.Millisecond, time.Second); ready {
		t.Fatal("old history remained eligible")
	}
}

func TestQualityCarrierAndBindingReplacementDiscardHistory(t *testing.T) {
	now := time.Now()
	e := selectionEndpoint(t, pathselection.Auto, now)
	p := e.paths[Direct]
	qualityRTT(p, now, 100*time.Millisecond)
	p.quality.probes[0] = pathProbe{sequence: 42, sent: now, queued: now}
	p.quality.pressure.drop(now, packetQueue)
	p.stats.RTT = 100 * time.Millisecond
	carrier, remote := memoryPair()
	defer remote.Close()
	if err := e.config.Direct.install(carrier, testDirectConsent); err != nil {
		t.Fatal(err)
	}
	p.refreshRevisionLocked()
	if p.alive || p.quality != (pathQuality{}) || p.stats.RTT != 0 {
		t.Fatal("carrier replacement retained quality evidence")
	}
	qualityRTT(p, now, 100*time.Millisecond)
	p.quality.pressure = queuePressure{drained: now, delay: time.Second}
	e.SuspendBinding()
	if p.quality != (pathQuality{}) {
		t.Fatal("suspended direct retained quality evidence")
	}
}

func TestQualityUniqueProbesAcceptSlowRepliesWithoutAmbiguousRTT(t *testing.T) {
	now := time.Now()
	e := selectionEndpoint(t, pathselection.Auto, now)
	p := e.paths[Direct]
	e.probeLocked(Direct, now)
	first := p.quality.probes[0]
	if !p.quality.start(first.sequence, now.Add(time.Millisecond)) {
		t.Fatal("queued probe was not tracked")
	}
	e.probeLocked(Direct, now.Add(100*time.Millisecond))
	second := p.quality.probes[1]
	if first.challenge == second.challenge || first.sequence == second.sequence {
		t.Fatal("probe challenge was retransmitted")
	}
	reply := tunnelv1.PeerPacket{BindingGeneration: uint64(e.binding.Generation), Payload: first.challenge[:]}
	e.probeReplyLocked(Direct, reply, p.revision, nil, now.Add(150*time.Millisecond))
	if p.stats.RTT != 149*time.Millisecond || p.stats.ProbeReplies != 1 {
		t.Fatal("delayed reply used the latest probe's send time", p.stats)
	}
	e.probeReplyLocked(Direct, reply, p.revision, nil, now.Add(151*time.Millisecond))
	if p.stats.ProbeReplies != 1 {
		t.Fatal("duplicate reply changed quality history")
	}
	p.quality.expire(now.Add(2*time.Second), time.Second, &p.stats)
	if p.stats.UnansweredProbes != 0 {
		t.Fatal("a locally queued probe was counted as unanswered")
	}
}

func TestQualityProbeTimeoutsAreBoundedAndRevisionScoped(t *testing.T) {
	now := time.Now()
	e := selectionEndpoint(t, pathselection.Auto, now)
	p := e.paths[Direct]
	for i := range qualityWindow + 10 {
		e.probeLocked(Direct, now.Add(time.Duration(i)*time.Millisecond))
	}
	if p.queue.count != qualityWindow {
		t.Fatal("pending probes exceeded their fixed bound", p.queue.count)
	}
	first := p.quality.probes[0]
	p.quality.start(first.sequence, now.Add(50*time.Millisecond))
	p.quality.expire(now.Add(1100*time.Millisecond), time.Second, &p.stats)
	if p.stats.UnansweredProbes != 1 {
		t.Fatal("sent and unsent probe timeouts were not separated", p.stats)
	}
	reply := tunnelv1.PeerPacket{BindingGeneration: uint64(e.binding.Generation), Payload: first.challenge[:]}
	e.probeReplyLocked(Direct, reply, p.revision, nil, now.Add(1101*time.Millisecond))
	if p.stats.ProbeReplies != 0 {
		t.Fatal("expired reply re-entered quality history")
	}
	p.quality.probes[0] = first
	reply.BindingGeneration++
	e.probeReplyLocked(Direct, reply, p.revision, nil, now.Add(100*time.Millisecond))
	if p.stats.ProbeReplies != 0 {
		t.Fatal("another binding supplied quality evidence")
	}
}
