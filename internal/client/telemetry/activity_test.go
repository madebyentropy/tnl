package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
	api "github.com/madebyentropy/tnl/pkg/api/integrations/telemetry/v1"
)

// controlled time keeps runner scheduling and SQLite I/O from spending the
// collector's best-effort deadline before these delivery assertions run.
func TestReportingMinimalContextsSendOnlyImmediateActivity(t *testing.T) {
	for _, test := range []struct {
		name, server  string
		ci, installed bool
	}{
		{"self-hosted", "https://private.example", false, false},
		{"ci", naming.DefaultControlURL, true, false},
		{"installed", naming.DefaultControlURL, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var bodies [][]byte
				var mu sync.Mutex
				delivered := make(chan struct{}, 4)
				metadata := api.Client{Version: "test", Os: "linux", Arch: "arm64", Ci: test.ci}
				c := collectorForTest(t, Config{ServerURL: test.server, MinimalOnly: test.installed, Metadata: &metadata,
					Client: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
						if r.URL.String() != ReceiverURL+"/active" {
							t.Errorf("minimal context sent usage to %s", r.URL)
						}
						data, err := io.ReadAll(r.Body)
						if err != nil || api.ValidateActivity(data) != nil {
							t.Error("invalid minimal body", string(data), err)
						}
						mu.Lock()
						bodies = append(bodies, data)
						mu.Unlock()
						delivered <- struct{}{}
						return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
					})}})
				// measure the activity wake-up independently of first-use disk writes.
				if _, err := c.state.InstallationID(t.Context()); err != nil {
					t.Fatal(err)
				}
				if !c.ensureNotice(t.Context()) {
					t.Fatal("activity notice setup failed")
				}
				s := c.BeginScope("publisher")
				s.Bind(test.server)
				s.Record(api.RelayConnect, api.Quic, api.Succeeded, time.Second)
				s.Demo()
				c.Report(Command(api.CommandOutcome{Command: "publish", Outcome: api.Succeeded}))
				s.Active()
				select {
				case <-delivered:
				case <-time.After(3 * time.Second):
					t.Fatal("first activity waited for a periodic timer")
				}
				for range 5 {
					s.Active()
				}
				flushForTest(t, c)
				s.Close()
				c.Close(context.Background())
				mu.Lock()
				defer mu.Unlock()
				if len(bodies) != 1 {
					t.Fatalf("daily attempts = %d", len(bodies))
				}
				var body api.Activity
				if json.Unmarshal(bodies[0], &body) != nil || body.Client != metadata || body.ServerKind != serverKind(test.server) {
					t.Fatal("activity metadata changed", string(bodies[0]))
				}
			})
		})
	}
}

func TestReportingActivityDailyClaimSurvivesFailureAndRestart(t *testing.T) {
	synctest.Test(t, testReportingActivityDailyClaimSurvivesFailureAndRestart)
}

func testReportingActivityDailyClaimSurvivesFailureAndRestart(t *testing.T) {
	now := time.Date(2026, 12, 1, 23, 59, 0, 0, time.UTC)
	deliveries := 0
	cfg := Config{ServerURL: "https://private.example", Now: func() time.Time { return now },
		Client: &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
			deliveries++
			return nil, errors.New("offline")
		})}}
	first := collectorForTest(t, cfg)
	cfg.Root = first.state.Root()
	scope := first.BeginScope("connector")
	scope.Active()
	flushForTest(t, first)
	scope.Close()
	first.Close(context.Background())
	next := collectorForTest(t, cfg)
	scope = next.BeginScope("connector")
	scope.Active()
	flushForTest(t, next)
	if deliveries != 1 {
		t.Fatal("failed activity retried today", deliveries)
	}
	now = now.Add(2 * time.Minute)
	next.observeActiveScopes()
	flushForTest(t, next)
	if deliveries != 2 {
		t.Fatal("active connector missed next day", deliveries)
	}
	scope.Close()
	now = now.Add(24 * time.Hour)
	next.observeActiveScopes()
	flushForTest(t, next)
	if deliveries != 2 {
		t.Fatal("closed connector kept reporting", deliveries)
	}
}

func TestReportingMinimalContextDoesNotDrainHostedUsageBacklog(t *testing.T) {
	for _, mode := range []string{"self-hosted", "ci", "installed"} {
		t.Run(mode, func(t *testing.T) {
			hosted := collectorForTest(t, Config{Client: &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
			})}})
			hosted.Report(Command(api.CommandOutcome{Command: "publish", Outcome: api.Failed}))
			flushForTest(t, hosted)
			root := hosted.state.Root()
			hosted.Close(context.Background())
			metadata := api.Client{Version: "test", Os: "linux", Arch: "arm64", Ci: mode == "ci"}
			server := naming.DefaultControlURL
			if mode == "self-hosted" {
				server = "https://private.example"
			}
			minimal := collectorForTest(t, Config{Root: root, ServerURL: server, MinimalOnly: mode == "installed", Metadata: &metadata,
				Client: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path != "/api/telemetry/active" {
						t.Error("minimal context delivered hosted usage backlog")
					}
					return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
				})}})
			scope := minimal.BeginScope("connector")
			scope.Active()
			flushForTest(t, minimal)
			pending, err := minimal.state.PendingTelemetryEvents(t.Context(), 25)
			if err != nil || len(pending) != 1 {
				t.Fatal("hosted usage backlog was lost", len(pending), err)
			}
			scope.Close()
		})
	}
}

func TestReportingUnknownAndDisabledScopesDoNotReportActivity(t *testing.T) {
	deliveries := 0
	c := collectorForTest(t, Config{Client: &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
		deliveries++
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})}})
	s := c.BeginScope("publisher")
	s.Bind("")
	s.Active()
	flushForTest(t, c)
	if err := c.state.SetTelemetryEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	c.refreshPreference()
	s.Bind(naming.DefaultControlURL)
	s.Active()
	flushForTest(t, c)
	s.Close()
	if deliveries != 0 {
		t.Fatal("unknown or opted-out scope reported")
	}
}

func TestReportingHostedScopeDoesNotEnableSelfHostedSibling(t *testing.T) {
	var batches []api.Batch
	var activity []api.Activity
	c := collectorForTest(t, Config{Client: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/telemetry/active" {
			var value api.Activity
			if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
				return nil, err
			}
			activity = append(activity, value)
		} else {
			var value api.Batch
			if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
				return nil, err
			}
			batches = append(batches, value)
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})}})
	hosted, private := c.BeginScope("publisher"), c.BeginScope("publisher")
	hosted.Bind(naming.DefaultControlURL)
	private.Bind("https://private.example")
	hosted.Record(api.RelayConnect, api.Quic, api.Succeeded, time.Millisecond)
	private.Record(api.RelayConnect, api.Wss, api.Failed, time.Minute)
	hosted.Active()
	private.Active()
	flushForTest(t, c)
	hosted.Close()
	private.Close()
	c.Close(context.Background())
	if len(activity) != 2 || len(batches) != 1 || len(batches[0].Events) != 1 {
		t.Fatal("mixed reporting contexts lost their separation", len(activity), len(batches))
	}
	report, err := batches[0].Events[0].Event.AsTransportEvent()
	if err != nil || len(report.Payload.Measurements) != 1 || report.Payload.Measurements[0].Path != api.Quic {
		t.Fatal("self-hosted observations entered the hosted report")
	}
}

func TestReportingOptOutCancelsActivityAndJoinsDelivery(t *testing.T) {
	entered := make(chan struct{})
	stopped := make(chan error, 1)
	c := collectorForTest(t, Config{ServerURL: "https://private.example",
		Client: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			close(entered)
			<-r.Context().Done()
			stopped <- r.Context().Err()
			return nil, r.Context().Err()
		})}})
	// prepare first-use state before testing cancellation of an in-flight request.
	if _, err := c.state.InstallationID(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !c.ensureNotice(t.Context()) {
		t.Fatal("activity notice setup failed")
	}
	flushForTest(t, c)
	s := c.BeginScope("connector")
	s.Active()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("activity did not start")
	}
	if err := c.state.SetTelemetryEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	c.refreshPreference()
	select {
	case err := <-stopped:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("activity reached its request deadline instead of being canceled by opt-out", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("opt-out did not cancel activity")
	}
	s.Close()
	c.Close(context.Background())
	select {
	case <-c.done:
	default:
		t.Fatal("collector did not join activity delivery")
	}
}

func TestReportingNoticePrecedesFirstSendAndFailedDisclosureCanRetry(t *testing.T) {
	synctest.Test(t, testReportingNoticePrecedesFirstSendAndFailedDisclosureCanRetry)
}

func testReportingNoticePrecedesFirstSendAndFailedDisclosureCanRetry(t *testing.T) {
	disclosed := false
	deliveries := 0
	c := collectorForTest(t, Config{ServerURL: "https://private.example",
		Client: &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
			if !disclosed {
				t.Error("report overtook disclosure")
			}
			deliveries++
			return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
		})}})
	c.notice = func(Notice) error { return errors.New("closed output") }
	s := c.BeginScope("connector")
	s.Active()
	flushForTest(t, c)
	if deliveries != 0 {
		t.Fatal("failed disclosure permitted reporting")
	}
	c.notice = func(Notice) error { disclosed = true; return nil }
	s.Active()
	flushForTest(t, c)
	s.Close()
	c.Close(context.Background())
	if !disclosed || deliveries != 1 {
		t.Fatal("failed disclosure prevented a later notice/report")
	}
}
