package main

import (
	"context"
	"encoding/json/v2"
	"io"
	"log"
	"sync/atomic"
	"time"
)

// awslogs forwards each JSON line to CloudWatch. use the same metric series
// across tasks and deployments, with one sample per serving task per minute.
func reportVisitors(ctx context.Context, out io.Writer, installation string, ready *atomic.Bool, takePeak func() (int, bool)) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case at := <-ticker.C:
			peak, serving := takePeak()
			if !serving || ctx.Err() != nil {
				return
			}
			// a pending installation or failed service isn't evidence of
			// inactivity. keep reporting actual visits during partial failure.
			if peak == 0 && !ready.Load() {
				continue
			}
			line, err := json.Marshal(map[string]any{
				"_aws": map[string]any{
					"Timestamp": at.UnixMilli(),
					"CloudWatchMetrics": []map[string]any{{
						"Namespace":  "tnl/Publisher",
						"Dimensions": [][]string{{"Installation"}},
						"Metrics":    []map[string]string{{"Name": "PeakVisitors", "Unit": "Count"}},
					}},
				},
				"Installation": installation,
				"PeakVisitors": peak,
			})
			if err == nil {
				_, err = out.Write(append(line, '\n'))
			}
			if err != nil {
				log.Print("publisher=metric_write_failed")
			}
		}
	}
}
