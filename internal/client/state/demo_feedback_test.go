package state

import (
	"context"
	"testing"
	"time"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestDemoResetIsScopedIdempotentAndPreservesVerifiedAuthors(t *testing.T) {
	f := newLocalFeedbackFixture(t)
	ctx := t.Context()
	projectThread, err := f.local.Create(ctx, feedbackService, feedbackRun, "retained", f.report(t))
	if err != nil {
		t.Fatal(err)
	}
	authorize := func(ctx context.Context, service, operation string) (controlv1.FeedbackAuthorization, error) {
		a, err := f.authorize(ctx, service, operation)
		a.ContentExpiresAt = new(time.Now().Add(time.Hour))
		return a, err
	}
	local, err := f.store.DemoFeedback(ctx, feedbackPreview, authorize)
	if err != nil {
		t.Fatal(err)
	}
	scope := controlv1.FeedbackScope{PreviewId: feedbackPreview, ServiceId: feedbackService, ServiceRunId: feedbackRun, RunNumber: 1, Service: "demo", PagePath: "/"}
	examples := []controlv1.FeedbackThread{{Report: controlv1.FeedbackReport{Text: "Example: click ping."}}}
	reset := func(day string, want bool) {
		t.Helper()
		got, err := f.store.ResetDemoFeedback(ctx, scope, day, examples)
		if err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	reset("2026-12-04", true)
	page, err := local.List(ctx, feedbackService, "", "", "")
	if err != nil || len(page.Threads) != 1 {
		t.Fatal(page, err)
	}
	seed := page.Threads[0]
	if seed.Report.Author == nil || seed.Report.Author.Verified || seed.Report.Author.IdentityId != nil || seed.Report.Author.DisplayName != "tnl demo — example" {
		t.Fatal(seed)
	}
	thread, err := local.Create(ctx, feedbackService, feedbackRun, "real-review", f.report(t))
	if err != nil || thread.Report.Author == nil || !thread.Report.Author.Verified {
		t.Fatal(thread, err)
	}
	reset("2026-12-04", false)
	page, err = local.List(ctx, feedbackService, "", "", "")
	if err != nil || len(page.Threads) != 2 {
		t.Fatal(page, err)
	}
	cursor := page.EventCursor
	reset("2026-12-05", true)
	page, err = local.List(ctx, feedbackService, "", "", "")
	if err != nil || len(page.Threads) != 1 || page.Threads[0].Id == seed.Id || page.EventCursor <= cursor {
		t.Fatal(page, err)
	}
	if _, err := f.local.GetFeedbackThread(ctx, projectThread.Id); err != nil {
		t.Fatal("project feedback was removed", err)
	}
}
