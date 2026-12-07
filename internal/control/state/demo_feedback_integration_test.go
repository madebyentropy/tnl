package state

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationDemoFeedbackUsesBrowserSignInWithoutAShare(t *testing.T) {
	for _, ephemeral := range []bool{false, true} {
		t.Run(map[bool]string{false: "saved", true: "ephemeral"}[ephemeral], func(t *testing.T) {
			testDemoFeedbackUsesBrowserSignInWithoutAShare(t, ephemeral)
		})
	}
}

func testDemoFeedbackUsesBrowserSignInWithoutAShare(t *testing.T, ephemeral bool) {
	f := newServiceHTTPFixture(t)
	d, ctx, now := f.database, t.Context(), f.now
	f.service = f.local(t, "demo", &config.HTTPService{Access: &config.Access{Mode: "anonymous"}})
	if _, err := d.pool.Exec(ctx, "UPDATE control.services SET ephemeral=$2 WHERE id=$1", f.service.ID, ephemeral); err != nil {
		t.Fatal(err)
	}
	f.run = f.publish(t, f.service)
	wrong := f.auth()
	wrong.Number++
	if _, err := d.CreateServiceRunPreview(ctx, wrong, now); !errors.Is(err, ErrFeedbackAccess) {
		t.Fatal("wrong run number created a demo preview", err)
	}
	preview, err := d.CreateServiceRunPreview(ctx, f.auth(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AuthorizeReviewerFeedback(ctx, f.auth(), preview.ID, "read",
		FeedbackActor{Kind: "reviewer", SourceIP: "2001:db8::9"}, now); !errors.Is(err, ErrVisitorSignIn) {
		t.Fatal("anonymous demo visitor read feedback", err)
	}
	handoff, _ := f.browser(t, preview.ID, f.project.ActorID)
	browser, err := d.RedeemServiceBrowserHandoff(ctx, f.auth(), handoff.Token, now)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := d.ServiceBrowserSession(ctx, f.auth(), browser.CookieSecret, false, now)
	if err != nil || !identity.Authenticated || !identity.VisitAllowed {
		t.Fatal("demo sign-in did not preserve current visitor access", err)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(browser.CookieSecret)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := d.IssueVisitorToken(ctx, testVisitorIssuer, f.auth().Subject, BrowserSessionTokenSource{Secret: browser.CookieSecret}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, bearer := range []bool{false, true} {
		actor := FeedbackActor{Kind: "reviewer", SourceIP: "2001:db8::9", BrowserCookieSecret: raw}
		if bearer {
			actor.VisitProof = FeedbackBearerVisitProof{Token: issued.Token}
		}
		for _, operation := range []string{"read", "report", "reply", "thread.resolved", "thread.reopened"} {
			decision, err := d.AuthorizeReviewerFeedback(ctx, f.auth(), preview.ID, operation, actor, now)
			if err != nil || decision.Author.DisplayName != identity.DisplayName || decision.Author.IdentityId == nil || *decision.Author.IdentityId != identity.IdentityID {
				t.Fatal("signed-in demo reviewer required a share or lost its name", bearer, operation, err)
			}
			if decision.ContentExpiresAt == nil || !decision.ContentExpiresAt.Equal(f.run.ExpiresAt) {
				t.Fatal("unbounded demo retention did not follow the active publisher lease", decision.ContentExpiresAt)
			}
		}
	}
	if !ephemeral {
		if err := d.CloseServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.GetPreview(ctx, preview.ID); !errors.Is(err, ErrPreviewNotFound) {
			t.Fatal("closed run retained its demo preview", err)
		}
		saved, err := d.GetService(ctx, f.service.ID, f.project.ActorID)
		if err != nil || saved.Ephemeral || !saved.Enabled || saved.Endpoint == nil || *saved.Endpoint != *f.service.Endpoint {
			t.Fatal("closing demo removed or changed the saved service", saved, err)
		}
		if _, err := d.CreateServiceRunPreview(ctx, f.auth(), now.Add(time.Second)); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("closed run recreated its demo preview", err)
		}
	}
}

func TestIntegrationDemoFeedbackCleanupAndRetainedProjectFeedback(t *testing.T) {
	for _, crashed := range []bool{false, true} {
		t.Run(map[bool]string{false: "shutdown", true: "expiry"}[crashed], func(t *testing.T) {
			f := newServiceHTTPFixture(t)
			d, ctx, now := f.database, t.Context(), f.now
			f.service = f.local(t, "web", &config.HTTPService{Access: &config.Access{Mode: "anonymous"}})
			if _, err := d.pool.Exec(ctx, "UPDATE control.services SET ephemeral=true,expires_at=$2 WHERE id=$1", f.service.ID, now.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			f.run = f.publish(t, f.service)
			demo, err := d.CreateServiceRunPreview(ctx, f.auth(), now)
			if err != nil {
				t.Fatal(err)
			}
			retry, err := d.CreateServiceRunPreview(ctx, f.auth(), now)
			if err != nil || retry.ID != demo.ID {
				t.Fatal("demo preview retry", retry, err)
			}
			project := f.preview(t, "real-project", f.service)
			actor := FeedbackActor{Kind: "reviewer", SourceIP: "192.0.2.9", BrowserCookieSecret: feedbackBrowserSecret(t, ctx, f, demo.ID, f.project.ActorID)}
			for _, preview := range []Preview{demo, project} {
				if _, err := d.AuthorizeReviewerFeedback(ctx, f.auth(), preview.ID, "report", actor, now); err != nil {
					t.Fatal(err)
				}
			}
			session := browserTestControlSession(t, d, f.project.ActorID, now)
			owner := WithControlPrincipal(ctx, ControlPrincipal{IdentityID: f.project.ActorID, SessionID: session.SessionID})
			if crashed {
				if _, err := d.ExpireServiceRuns(ctx, now.Add(10*time.Minute)); err != nil {
					t.Fatal(err)
				}
			} else if err := d.CloseServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ExpireServiceRuns(ctx, now.Add(10*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if _, err := d.GetPreview(ctx, demo.ID); !errors.Is(err, ErrPreviewNotFound) {
				t.Fatal("demo preview survived", err)
			}
			if _, err := d.AuthorizeReviewerFeedback(ctx, f.auth(), demo.ID, "read", actor, now.Add(10*time.Minute)); err == nil {
				t.Fatal("closed demo retained authorization")
			}
			service, err := controlstatedb.New(d.pool).GetFeedbackService(ctx, f.service.ID)
			if err != nil || service.TeamID != text(f.project.TeamID) || service.GuestID.Valid || !service.DeletedAt.Valid {
				t.Fatal("lost retained feedback ownership", service, err)
			}
			if _, err := d.AuthorizeImplementerFeedback(owner, f.project.ActorID, f.service.ID, project.ID, "thread.resolved", now.Add(10*time.Minute)); err != nil {
				t.Fatal("retained project feedback could not be resolved", err)
			}
			reply, err := d.AuthorizeImplementerFeedback(owner, f.project.ActorID, f.service.ID, project.ID, "reply", now.Add(10*time.Minute))
			if err != nil || !reply.Author.Verified || reply.Author.IdentityId == nil || *reply.Author.IdentityId != f.project.ActorID {
				t.Fatal("authorized manager could not reply to retained resolved feedback", err)
			}
			if _, err := d.AuthorizeReviewerFeedback(ctx, f.auth(), project.ID, "reply", actor, now.Add(10*time.Minute)); !errors.Is(err, ErrServiceAccess) {
				t.Fatal("retained history restored deleted service reviewer authority", err)
			}
		})
	}
}
