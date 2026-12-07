//go:build !js || !wasm

package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/demo"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestDemoSeedsUseExistingFeedbackAPIAndJoinResetWorker(t *testing.T) {
	runtime := &feedbackRuntime{
		client: &feedbackControlStub{}, state: testFeedbackState(t), demo: true,
		previewID: "pv_0123456789abcdefghijkl", service: "demo",
		serviceID: "svc_0123456789abcdefghijkl", runID: "srun_0123456789abcdefghijkl", number: 1, token: "run-token",
		browsers: make(map[[32]byte]*browserTrail),
	}
	app := demo.New(demo.Options{})
	if err := runtime.startDemo(t.Context(), app.ResetActivity); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.close(context.Background()) })
	read := func() controlv1.FeedbackThreadPage {
		t.Helper()
		response := httptest.NewRecorder()
		runtime.handle(response, httptest.NewRequest(http.MethodGet, "/__tnl/feedback?path=%2F", nil), feedbackAuthorization{allowed: true})
		var page controlv1.FeedbackThreadPage
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Threads) != 3 {
			t.Fatal(response.Code, response.Body.String())
		}
		for _, thread := range page.Threads {
			if thread.Report.Author == nil || thread.Report.Author.Verified || thread.Report.Author.IdentityId != nil || thread.Anchor == nil {
				t.Fatal(thread)
			}
		}
		return page
	}
	before := read()
	if err := runtime.resetDemo(t.Context(), time.Now().AddDate(0, 0, 1), app.ResetActivity); err != nil {
		t.Fatal(err)
	}
	after := read()
	if after.EventCursor <= before.EventCursor {
		t.Fatal("reset reused event cursor")
	}
	if err := runtime.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runtime.demoDone:
	default:
		t.Fatal("reset worker not joined")
	}
}

type demoResetClockState struct {
	feedbackState
	resets   atomic.Int32
	discards atomic.Int32
}

func (s *demoResetClockState) ResetDemoFeedback(context.Context, controlv1.FeedbackScope, string, []controlv1.FeedbackThread) (bool, error) {
	s.resets.Add(1)
	return true, nil
}

func (s *demoResetClockState) DiscardDemoFeedback(context.Context, string) error {
	s.discards.Add(1)
	return nil
}

func TestDemoResetWorkerRunsAtPacificMidnightAndStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := &demoResetClockState{}
		runtime := &feedbackRuntime{state: state, demo: true}
		var activity atomic.Int32
		if err := runtime.startDemo(t.Context(), func() { activity.Add(1) }); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		_, midnight := demo.ResetDay(time.Now())
		time.Sleep(time.Until(midnight) - time.Nanosecond)
		if state.resets.Load() != 1 || activity.Load() != 1 {
			t.Fatal("reset ran before midnight")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if state.resets.Load() != 2 || activity.Load() != 2 {
			t.Fatal("midnight did not reset feedback and activity")
		}
		// closing an alias cannot discard the primary's content.
		alias := &feedbackRuntime{state: state, demo: true, alias: true}
		if err := alias.close(t.Context()); err != nil || state.discards.Load() != 0 {
			t.Fatal(err)
		}
		if err := runtime.close(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Hour)
		if state.resets.Load() != 2 {
			t.Fatal("joined reset worker ran again")
		}
	})
}
