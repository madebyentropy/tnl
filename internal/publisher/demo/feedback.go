package demo

import (
	"time"
	_ "time/tzdata"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

var resetLocation = func() *time.Location {
	location, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		panic(err)
	}
	return location
}()

// resetDay uses calendar midnights, including the 23/25-hour DST days.
func ResetDay(now time.Time) (string, time.Time) {
	local := now.In(resetLocation)
	return local.Format("2006-01-02"), time.Date(local.Year(), local.Month(), local.Day()+1, 0, 0, 0, 0, resetLocation)
}

func FeedbackExamples() []controlv1.FeedbackThread {
	examples := []struct{ selector, text string }{
		{"#ping", "Example: click ping to send a real request through this public URL. The count and browser round trip update when pong arrives."},
		{"#network-diagram", "Example: ingress and relay labels describe this request's path. RTT values estimate whole transport sessions; they are not per-request timings and cannot be added together."},
		{"#pong", "Example: comments can attach to the response as well as the diagram. This pin is unverified sample feedback."},
	}
	result := make([]controlv1.FeedbackThread, 0, len(examples))
	for _, example := range examples {
		result = append(result, controlv1.FeedbackThread{
			Report: controlv1.FeedbackReport{Text: example.text},
			Anchor: &controlv1.FeedbackAnchor{SchemaVersion: 1, Selectors: []string{example.selector}, X: 0.5, Y: 0.5},
			Evidence: controlv1.FeedbackEvidence{SchemaVersion: 1, Actions: []struct {
				Label  *string                               `json:"label,omitempty"`
				Path   *string                               `json:"path,omitempty"`
				TestId *string                               `json:"test_id,omitempty"`
				Type   controlv1.FeedbackEvidenceActionsType `json:"type"`
			}{}, FailedRequests: []struct {
				DurationMs int    `json:"duration_ms"`
				Method     string `json:"method"`
				Path       string `json:"path"`
				Status     int    `json:"status"`
			}{}},
			SourceAtReport: controlv1.SourceState{SchemaVersion: 1, ChangedFiles: []controlv1.SourceFileState{}},
		})
	}
	return result
}
