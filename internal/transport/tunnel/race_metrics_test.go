//go:build !js || !wasm

package tunnel

import (
	"context"
	"testing"

	"github.com/madebyentropy/tnl/internal/observability"
)

func TestRaceRecordsBothTransportCandidateOutcomes(t *testing.T) {
	metrics := observability.New("publisher")
	t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })
	testRaceUsesFallbackAfterPrimaryFailure(t, observability.WithMetrics(tunnelContext(t), metrics))
	families, err := metrics.Gather()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]uint64{}
	for _, family := range families {
		if family.GetName() != "tnl_publisher_transport_candidate_duration_seconds" {
			continue
		}
		for _, point := range family.Metric {
			labels := map[string]string{}
			for _, label := range point.Label {
				labels[label.GetName()] = label.GetValue()
			}
			counts[labels["tnl_transport"]+"/"+labels["tnl_outcome"]] += point.GetHistogram().GetSampleCount()
		}
	}
	if len(counts) != 2 || counts["quic/error"] != 1 || counts["wss/success"] != 1 {
		t.Fatal("failed primary candidate disappeared behind successful race result", counts)
	}
}

func TestRaceJoinsLosingCandidateMetricsBeforeReturning(t *testing.T) {
	testRaceJoinsLosingCandidatesBeforeReturning(t, func(t *testing.T) (context.Context, func()) {
		metrics := observability.New("publisher")
		t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })
		return observability.WithMetrics(t.Context(), metrics), func() {
			families, err := metrics.Gather()
			if err != nil {
				t.Fatal(err)
			}
			var observations uint64
			for _, family := range families {
				if family.GetName() == "tnl_publisher_transport_candidate_duration_seconds" {
					for _, point := range family.Metric {
						observations += point.GetHistogram().GetSampleCount()
					}
				}
			}
			if observations != 2 {
				t.Fatal("race returned before both candidate observations finished", observations)
			}
		}
	})
}
