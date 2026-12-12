package peer

import (
	"testing"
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
		e.paths[index] = &path{alive: true, ack: now, queue: make(chan queuedFrame, packetQueue)}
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
	missing.quality.record(qualitySample{at: now, missed: true})
	for _, rtt := range []time.Duration{1, 39, 1, 39} {
		variable.quality.record(qualitySample{at: now, rtt: rtt * time.Millisecond})
	}
	for i := range qualityMinimum {
		queued.quality.samples[i].queue = 30 * time.Millisecond
	}
	dropped.quality.queueDrop = now
	score := func(p *path) time.Duration {
		t.Helper()
		value, ready := p.quality.score(now, 100*time.Millisecond, time.Second)
		if !ready {
			t.Fatal("bounded samples did not produce a score")
		}
		return value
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
	p.quality.queueDrop = now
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
	if len(p.queue) != qualityWindow {
		t.Fatal("pending probes exceeded their fixed bound", len(p.queue))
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
