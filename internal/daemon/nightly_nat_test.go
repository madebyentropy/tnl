package daemon

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
)

func (n *connectorNATNetwork) exercise(t *testing.T, ctx context.Context, scenario connectorNATScenario, exchange func()) {
	t.Helper()
	switch scenario.Exercise {
	case "ladder", "mixed", "mobility", "degradation", "composed":
		if len(scenario.Conditions) == 0 {
			t.Fatal("empty network trace")
		}
		isolated := false
		for i, c := range scenario.Conditions {
			duration := time.Duration(c.Seconds) * time.Second
			if c.Name == "relay-a-only" || c.Name == "relay-b-only" {
				n.requireDrops(t, ctx, c.Name, duration, exchange)
				isolated = true
				continue
			}
			if isolated {
				n.apply(t, ctx, "relay-restore")
				isolated = false
			}
			action := fmt.Sprintf("step-%d", i)
			n.apply(t, ctx, action)
			n.progress(t, ctx, c.Name, duration, exchange)
			n.apply(t, ctx, "check-"+action)
		}
		n.apply(t, ctx, "quality-clear")
		connectorNATRestoreDirect(t, ctx, scenario, n, exchange)
		connectorNATDirectOnly(t, ctx, scenario, n, exchange)
	case "mtu":
		for _, action := range []string{"mtu-up", "mtu-down"} {
			n.requireDrops(t, ctx, action, 20*time.Second, exchange)
			// require delivery with both relays withheld while the size
			// restriction is still active. small health checks cannot pass it.
			connectorNATDirectOnly(t, ctx, scenario, n, exchange)
			n.apply(t, ctx, "mtu-clear")
			n.progress(t, ctx, "mtu-clear", 10*time.Second, exchange)
			connectorNATDirectOnly(t, ctx, scenario, n, exchange)
		}
	default:
		t.Fatal("unknown nightly network exercise", scenario.Exercise)
	}
}

// only the active MTU or excluded-relay rule increments fault_drop.
func (n *connectorNATNetwork) requireDrops(t *testing.T, ctx context.Context, action string, duration time.Duration, exchange func()) {
	t.Helper()
	drops := func() uint64 {
		n.apply(t, ctx, "evidence")
		return natRouterCounters(t, ctx, "router-a")["fault_drop"] + natRouterCounters(t, ctx, "router-b")["fault_drop"]
	}
	before := drops()
	n.apply(t, ctx, action)
	n.progress(t, ctx, action, duration, exchange)
	if drops() <= before {
		t.Fatal("no packets encountered the drop rule", action)
	}
}

// each interval starts after the router acknowledges the change. keep the
// unfinished interval on failure, including the last verified exchange.
type networkInterval struct {
	Action       string
	Start        time.Time
	Exchanges    int
	LastReply    time.Time
	LongestReply time.Duration
	FirstReply   time.Duration
	Complete     bool
	Paths        [2]peer.ConnectivityState
}

func (n *connectorNATNetwork) progress(t *testing.T, ctx context.Context, action string, duration time.Duration, exchange func()) {
	t.Helper()
	n.timeline = append(n.timeline, networkInterval{Action: action, Start: time.Now()})
	interval := &n.timeline[len(n.timeline)-1]
	defer func() {
		for i, side := range []string{"connector", "publisher"} {
			var observed connectorNATObservation
			if _, err := connectorNATRead(side+".connectivity", &observed); err != nil {
				t.Error(err)
			}
			// checking for a better path doesn't replace the current one.
			for _, state := range observed.States {
				if state != peer.ConnectivityChecking {
					interval.Paths[i] = state
				}
			}
		}
		connectorNATWrite(t, "timeline.json", n.timeline)
	}()
	connectorNATWrite(t, "timeline.json", n.timeline)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		start := time.Now()
		exchange()
		interval.Exchanges++
		interval.LastReply = time.Now()
		if interval.Exchanges == 1 {
			interval.FirstReply = interval.LastReply.Sub(interval.Start)
		}
		interval.LongestReply = max(interval.LongestReply, interval.LastReply.Sub(start))
		if start.Sub(interval.Start) >= duration {
			interval.Complete = true
			t.Logf("network action=%s exchanges=%d longest=%s", action, interval.Exchanges, interval.LongestReply)
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}
