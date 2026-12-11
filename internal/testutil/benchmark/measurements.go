// package benchmark records bounded reference measurements shared by test owners.
package benchmark

import (
	"encoding/json"
	"flag"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

var (
	output  = flag.String("tnl-benchmark-output", "", "reference benchmark result directory")
	samples = flag.Int("tnl-benchmark-samples", 5, "reference benchmark repetitions (3-15)")
)

type Point struct {
	ID     string    `json:"id"`
	Values []float64 `json:"values"`
}

type Measurements struct {
	points []Point
}

func Samples(t testing.TB) int {
	t.Helper()
	if *output == "" || *samples < 3 || *samples > 15 {
		t.Fatal("reference benchmarks require an output directory and 3-15 samples")
	}
	return *samples
}

func (m *Measurements) Add(id string, value float64) {
	for i := range m.points {
		if m.points[i].ID == id {
			m.points[i].Values = append(m.points[i].Values, value)
			return
		}
	}
	m.points = append(m.points, Point{ID: id, Values: []float64{value}})
}

func (m *Measurements) Duration(id string, value time.Duration) {
	m.Add(id, float64(value)/float64(time.Millisecond))
}

func (m *Measurements) Latencies(prefix, transport string, values []time.Duration) {
	sorted := slices.Sorted(slices.Values(values))
	for _, percentile := range []struct {
		name  string
		value float64
	}{{"p50", .5}, {"p95", .95}} {
		index := max(0, int(math.Ceil(float64(len(sorted))*percentile.value))-1)
		m.Duration(prefix+"."+percentile.name+"."+transport, sorted[index])
	}
}

func (m *Measurements) Write(t testing.TB, owner string) {
	t.Helper()
	if t.Failed() {
		return
	}
	for _, point := range m.points {
		if len(point.Values) != Samples(t) {
			t.Fatalf("%s: got %d samples, want %d", point.ID, len(point.Values), *samples)
		}
		for _, value := range point.Values {
			if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
				t.Fatalf("%s: invalid benchmark value", point.ID)
			}
		}
	}
	data, err := json.Marshal(m.points)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*output, owner+".json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}
