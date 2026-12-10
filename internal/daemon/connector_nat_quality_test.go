package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/peer"
)

func connectorNATRestoreDirect(t *testing.T, ctx context.Context, scenario connectorNATScenario, network *connectorNATNetwork, exchange func(), after ...[2]int) {
	t.Helper()
	// auto need not leave a healthy relay for an equally good direct path.
	// make direct measurably better when a recovery assertion requires it.
	if scenario.PathSelection != pathselection.PreferDirect {
		network.apply(t, ctx, "quality-recover")
	}
	connectorNATWaitPath(t, ctx, true, exchange, after...)
	if scenario.PathSelection != pathselection.PreferDirect {
		network.apply(t, ctx, "quality-clear")
	}
}

func connectorNATQuality(t *testing.T, ctx context.Context, scenario connectorNATScenario, network *connectorNATNetwork, exchange func()) {
	t.Helper()
	attempts := func() (counts [2]int) {
		t.Helper()
		for index, side := range []string{"connector", "publisher"} {
			var observed connectorNATObservation
			connectorNATAwait(t, ctx, side+".connectivity", &observed)
			counts[index] = len(observed.Attempts)
		}
		return counts
	}
	original := attempts()
	network.apply(t, ctx, "quality-"+scenario.Quality)
	exchange()
	if scenario.PathSelection != pathselection.PreferDirect {
		connectorNATWaitPath(t, ctx, false, exchange)
	} else {
		// observe longer than the quality window's initial scoring and hold
		// periods, while checking progress on the original application session.
		until := time.NewTimer(12 * time.Second)
		defer until.Stop()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
	observe:
		for {
			for _, side := range []string{"connector", "publisher"} {
				var observed connectorNATObservation
				connectorNATAwait(t, ctx, side+".connectivity", &observed)
				if len(observed.States) == 0 || observed.States[len(observed.States)-1] != peer.ConnectivityDirect {
					t.Fatal("prefer-direct moved away from a reachable direct path", side)
				}
			}
			exchange()
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-until.C:
				break observe
			case <-ticker.C:
			}
		}
	}
	// withholding relays must reuse the still-installed direct carrier, without
	// a new connectivity attempt, even after auto selected a better relay.
	connectorNATDirectOnly(t, ctx, scenario, network, exchange)
	connectorNATWaitPath(t, ctx, true, exchange)
	if got := attempts(); got != original {
		t.Fatalf("quality selection replaced healthy direct connectivity: before=%v after=%v", original, got)
	}
	if scenario.PathSelection != pathselection.PreferDirect {
		connectorNATWaitPath(t, ctx, false, exchange)
	}
	network.apply(t, ctx, "quality-recover")
	connectorNATWaitPath(t, ctx, true, exchange)
	exchange()
	if got := attempts(); got != original {
		t.Fatalf("quality recovery required new direct connectivity: before=%v after=%v", original, got)
	}
	network.apply(t, ctx, "quality-clear")
	t.Log("quality selection and recovery retained the original application session and direct carrier")
}
