//go:build !js || !wasm

package service

import (
	"context"
	"log"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/demo"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// demo configuration shares feedback, reset, and readiness observations across demo
// entry points. the caller still owns its saved or temporary publication.
func ConfigureDemo(config *RunConfig, app *demo.Server) {
	config.Demo, config.Feedback, config.ProjectService = true, true, "demo"
	config.DemoReset = app.ResetActivity
	observe := config.ObserveReadiness
	config.ObserveReadiness = func(status RunStatus) {
		ready := status.Connected
		for slot := range ready {
			ready[slot] = ready[slot] && status.Ready && !status.Draining
		}
		app.SetConnections(ready, status.LastCheck, status.LeaseExpiresAt)
		if observe != nil {
			observe(status)
		}
	}
}

func (f *feedbackRuntime) resetDemo(ctx context.Context, now time.Time, reset func()) error {
	day, _ := demo.ResetDay(now)
	scope := controlv1.FeedbackScope{PreviewId: f.previewID, ServiceId: f.serviceID, ServiceRunId: f.runID, RunNumber: f.number, Service: "demo", PagePath: "/", PageTitle: new("tnl demo")}
	changed, err := f.state.ResetDemoFeedback(ctx, scope, day, demo.FeedbackExamples())
	if err != nil {
		return err
	}
	if changed {
		f.mu.Lock()
		clear(f.browsers)
		f.mu.Unlock()
		if reset != nil {
			reset()
		}
	}
	return nil
}

func (f *feedbackRuntime) startDemo(ctx context.Context, reset func()) error {
	if err := f.resetDemo(ctx, time.Now(), reset); err != nil {
		return err
	}
	ctx, f.stopDemo = context.WithCancel(ctx)
	f.demoDone = make(chan struct{})
	go func() {
		defer close(f.demoDone)
		for {
			_, next := demo.ResetDay(time.Now())
			timer := time.NewTimer(time.Until(next))
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			for {
				bounded, stop := context.WithTimeout(ctx, 5*time.Second)
				err := f.resetDemo(bounded, time.Now(), reset)
				stop()
				if err == nil {
					break
				}
				if ctx.Err() != nil {
					return
				}
				log.Print("demo feedback reset failed; retrying in one minute")
				retry := time.NewTimer(time.Minute)
				select {
				case <-ctx.Done():
					retry.Stop()
					return
				case <-retry.C:
				}
			}
		}
	}()
	return nil
}
