package benchmark

import (
	"testing"
	"time"
)

func TestLatencyPercentilesUseExactSamples(t *testing.T) {
	var values []time.Duration
	for index := range 100 {
		values = append(values, time.Duration(100-index)*time.Millisecond)
	}
	var measurements Measurements
	measurements.Latencies("http.new", "quic", values)
	for index, expected := range []float64{50, 95} {
		if got := measurements.points[index].Values[0]; got != expected {
			t.Fatalf("percentile = %g, want %g", got, expected)
		}
	}
	measurements.Duration("publish.ready.quic", 1500*time.Microsecond)
	measurements.Duration("publish.ready.quic", 2500*time.Microsecond)
	point := measurements.points[2]
	if point.ID != "publish.ready.quic" || len(point.Values) != 2 || point.Values[0] != 1.5 || point.Values[1] != 2.5 {
		t.Fatalf("duration samples changed their units or identity: %+v", point)
	}
}
