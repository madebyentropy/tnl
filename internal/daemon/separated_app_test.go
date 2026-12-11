package daemon

import (
	"testing"
	"time"
)

// a paced upload occupies the request body for the whole measurement window.
// keep its fixture read deadline outside that window and its completion grace.
func separatedAppReadBudget(durations ...time.Duration) time.Duration {
	budget := 30 * time.Second
	for _, duration := range durations {
		budget = max(budget, duration+10*time.Second)
	}
	return budget
}

func TestSeparatedAppReadBudgetIncludesWholeUpload(t *testing.T) {
	if got := separatedAppReadBudget(30*time.Second, 0, 0); got != 40*time.Second {
		t.Fatalf("30-second paced upload has read budget %s", got)
	}
	if got := separatedAppReadBudget(10*time.Second, 5*time.Minute, 0); got != 5*time.Minute+10*time.Second {
		t.Fatalf("separate bandwidth window has read budget %s", got)
	}
}
