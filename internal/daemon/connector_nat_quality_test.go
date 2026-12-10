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
			if scenario.Quality != "loss" {
				for _, side := range []string{"connector", "publisher"} {
					var observed connectorNATObservation
					connectorNATAwait(t, ctx, side+".connectivity", &observed)
					if len(observed.States) == 0 || observed.States[len(observed.States)-1] != peer.ConnectivityDirect {
						t.Fatal("prefer-direct moved away from a reachable direct path", side)
					}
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
		// loss can temporarily fail packet health even with current consent.
		// prefer-direct must resume direct while the impairment is still present,
		// without requiring relay withdrawal to force the preference.
		connectorNATWaitPath(t, ctx, true, exchange)
	}
	// with delay alone, withholding relays must reuse the still-installed direct
	// carrier. loss may require health recovery, but never another app connection.
	connectorNATDirectOnly(t, ctx, scenario, network, exchange)
	connectorNATWaitPath(t, ctx, true, exchange)
	if got := attempts(); scenario.Quality != "loss" && got != original {
		t.Fatalf("quality selection replaced healthy direct connectivity: before=%v after=%v", original, got)
	}
	if scenario.PathSelection != pathselection.PreferDirect {
		connectorNATWaitPath(t, ctx, false, exchange)
	}
	network.apply(t, ctx, "quality-recover")
	connectorNATWaitPath(t, ctx, true, exchange)
	exchange()
	if got := attempts(); scenario.Quality != "loss" && got != original {
		t.Fatalf("quality recovery required new direct connectivity: before=%v after=%v", original, got)
	}
	network.apply(t, ctx, "quality-clear")
	t.Logf("quality selection and recovery retained the original application session; direct attempts before=%v after=%v", original, attempts())
}
