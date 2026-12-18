package main

import (
	"bytes"
	"encoding/json/v2"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestVisitorMetric(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var output bytes.Buffer
		var ready atomic.Bool
		start := time.Now()
		reportVisitors(t.Context(), &output, "setup_example", &ready, func() (int, bool) {
			switch time.Since(start) {
			case time.Minute:
				return 0, true // awaiting approval
			case 2 * time.Minute:
				return 5, true // some services still starting
			case 3 * time.Minute:
				ready.Store(true)
				return 0, true
			case 4 * time.Minute:
				ready.Store(false)
				return 0, true // a failed service is not proof of inactivity
			default:
				ready.Store(true)
				return 0, false // retiring
			}
		})
		for i, want := range []int{5, 0} {
			at := start.Add(time.Duration(i+2) * time.Minute)
			line, err := output.ReadBytes('\n')
			var event struct {
				Installation string
				PeakVisitors *int
				AWS          struct {
					Timestamp         int64
					CloudWatchMetrics []struct {
						Namespace  string
						Dimensions [][]string
						Metrics    []struct{ Name, Unit string }
					}
				} `json:"_aws"`
			}
			if err != nil || json.Unmarshal(line, &event) != nil ||
				event.Installation != "setup_example" || event.PeakVisitors == nil || *event.PeakVisitors != want ||
				event.AWS.Timestamp != at.UnixMilli() || len(event.AWS.CloudWatchMetrics) != 1 {
				t.Fatalf("expected one timestamped log event for %d visitors, got %q", want, line)
			}
			m := event.AWS.CloudWatchMetrics[0]
			if m.Namespace != "tnl/Publisher" || len(m.Dimensions) != 1 || len(m.Dimensions[0]) != 1 ||
				m.Dimensions[0][0] != "Installation" || len(m.Metrics) != 1 ||
				m.Metrics[0].Name != "PeakVisitors" || m.Metrics[0].Unit != "Count" {
				t.Fatalf("unexpected metric series: %s", line)
			}
		}
		if output.Len() != 0 {
			t.Fatal("reported unavailable capacity", output.String())
		}
	})
}
