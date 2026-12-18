package daemon

import (
	"context"
	"testing"
	"time"
)

// count large packets on both routers, after filtering. the direct counters
// match only the opposite peer, never a relay address.
type familyCounters struct {
	V4, V6         [4]uint64
	Relay4, Relay6 [2]uint64
}

const familyRecoveryBudget = 30 * time.Second

func (n *connectorNATNetwork) families(t *testing.T, ctx context.Context) (result familyCounters) {
	t.Helper()
	n.apply(t, ctx, "evidence")
	for i, router := range []string{"router-a", "router-b"} {
		c := natRouterCounters(t, ctx, router)
		result.V4[2*i], result.V4[2*i+1] = c["v4_out"], c["v4_in"]
		result.V6[2*i], result.V6[2*i+1] = c["v6_out"], c["v6_in"]
		result.Relay4[i], result.Relay6[i] = c["relay4"], c["relay6"]
	}
	return result
}

func (n *connectorNATNetwork) runFamilies(t *testing.T, ctx context.Context, scenario connectorNATScenario, recorded *rebindingControl, exchange func()) {
	side := scenario.Fault
	inflight := scenario.Name == "nightly-ip-family-inflight"
	change := func(state string) { n.apply(t, ctx, side+":"+state) }
	direct := func(label string, ipv6 bool, after ...[2]int) {
		t.Helper()
		connectorNATWaitPath(t, ctx, true, exchange, after...)
		n.apply(t, ctx, "direct-only")
		before := n.families(t, ctx)
		n.progress(t, ctx, label, time.Second, exchange)
		got := n.families(t, ctx)
		n.apply(t, ctx, "relay-restore")
		t.Logf("%s direct counters: %+v -> %+v", label, before, got)
		if got.Relay4 != before.Relay4 || got.Relay6 != before.Relay6 {
			t.Fatal("relay packets crossed a direct-only fence", label)
		}
		start, end, excluded, other := before.V4, got.V4, before.V6, got.V6
		if ipv6 {
			start, end, excluded, other = before.V6, got.V6, before.V4, got.V4
		}
		for i := range start {
			if end[i] <= start[i] || other[i] != excluded[i] {
				t.Fatal("wrong direct packet family", label, i)
			}
		}
	}
	relay := func(family string) {
		t.Helper()
		label := family + "-fallback"
		n.apply(t, ctx, "startup-block")
		connectorNATWaitPath(t, ctx, false, exchange)
		before := n.families(t, ctx)
		n.progress(t, ctx, label, time.Second, exchange)
		got := n.families(t, ctx)
		t.Logf("%s relay counters: %+v -> %+v", label, before, got)
		if got.V4 != before.V4 || got.V6 != before.V6 {
			t.Fatal("direct packets crossed a relay-only fence", label)
		}
		for i, endpoint := range []string{"connector", "publisher"} {
			v4 := got.Relay4[i] > before.Relay4[i]
			v6 := got.Relay6[i] > before.Relay6[i]
			if !v4 && !v6 {
				t.Fatal("no relay traffic", label, endpoint)
			}
			if (side == "both" || side == endpoint) && (family == "v6" && v4 || family == "v4" && v6) {
				t.Fatal("relay used withdrawn family", label, endpoint)
			}
		}
		n.apply(t, ctx, "relay-restore")
	}
	// the in-flight case writes immediately. both modes must prove activation
	// and count the entire switch against the first reply deadline.
	move := func(state string) {
		t.Helper()
		before := recorded.activated.Load()
		resume := func() {
			t.Helper()
			if !inflight {
				privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
					return recorded.activated.Load() > before, nil
				})
			}
			exchange()
		}
		if state == "gap-to-v4" {
			n.requireDrops(t, ctx, side+":"+state, 3*time.Second, resume)
		} else {
			change(state)
			n.progress(t, ctx, "withdraw-v4", 3*time.Second, resume)
		}
		if elapsed := n.timeline[len(n.timeline)-1].FirstReply; elapsed >= familyRecoveryBudget {
			t.Fatal("recovery reached the peer idle deadline", state, elapsed)
		}
		if recorded.activated.Load() <= before {
			t.Fatal("family change did not activate a new binding", state)
		}
	}
	direct("v4", false)
	if inflight {
		// preserve the original failure: pooled IPv4 control sockets get
		// no reset before the route disappears and a write is outstanding.
		change("dual")
	} else {
		change("overlap")
	}
	n.progress(t, ctx, "overlap", 2*time.Second, exchange)
	visits := connectorNATDirectVisits(t)
	move("v6")
	direct("v6", true, visits)
	relay("v6")
	move("gap-to-v4")
	change("v4")
	relay("v4")
	direct("v4-restored", false)
	for _, fault := range []string{"broken-v4", "broken-v6"} {
		visits := connectorNATDirectVisits(t)
		n.requireDrops(t, ctx, side+":"+fault, 3*time.Second, exchange)
		direct("recover-"+fault, fault == "broken-v4", visits)
	}
	change("dual")
	relay("dual")
}
