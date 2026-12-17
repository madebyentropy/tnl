package control

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/testutil"
)

func TestPinnedSelectionRejectsSubstitutionAndColdStart(t *testing.T) {
	const pin = "p-abcdefghijkl"
	for _, response := range []struct {
		status int
		body   string
	}{
		{201, `{"service_run_id":"missing"}`},
		{201, `{"service_run_id":"different","publisher":"p-abcdefghijkm"}`},
		{503, `{"code":"publisher_starting"}`},
	} {
		calls := 0
		client, err := New("https://control.example", testutil.HTTPClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			calls++
			if calls > 1 {
				t.Fatal("pinned selection retried")
			}
			return &http.Response{StatusCode: response.status, Header: http.Header{"Retry-After": {"1"}},
				Body: io.NopCloser(strings.NewReader(response.body))}, nil
		})), "session")
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.SelectPublisherRun(t.Context(), "service", "device", pin)
		reason, _ := failure.ReasonOf(err)
		if calls != 1 || response.status == 201 && reason != failure.ServerResponseInvalid || response.status == 503 && !errors.Is(err, ErrUnavailable) {
			t.Fatal("unexpected pinned selection result", response.body, calls, err)
		}
	}
}

func TestSelectionWaitsOnlyForExplicitColdStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		calls := 0
		code := "publisher_starting"
		client, err := New("https://control.example", testutil.HTTPClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Body != nil {
				defer r.Body.Close()
			}
			calls++
			if calls == 2 {
				return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader(`{"service_run_id":"ready"}`))}, nil
			}
			return &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"3"}},
				Body: io.NopCloser(strings.NewReader(`{"code":"` + code + `"}`))}, nil
		})), "session")
		if err != nil {
			t.Fatal(err)
		}
		selected, err := client.SelectServiceRun(t.Context(), "service", "device")
		if err != nil || selected.ServiceRunId != "ready" || calls != 2 || time.Since(start) != 3*time.Second {
			t.Fatal("selection did not wait for Retry-After", calls, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := client.SelectWorkloadServiceRun(ctx, "workload", "service"); !errors.Is(err, context.DeadlineExceeded) || calls != 3 {
			t.Fatal("wait exceeded the caller's deadline", calls, err)
		}
		code = "publisher_capacity"
		if _, err := client.SelectDeploymentServiceRun(t.Context(), "team", "project", "prod", "service", "", []byte(`{"kind":"device"}`)); !errors.Is(err, ErrUnavailable) || calls != 4 {
			t.Fatal("capacity error retried", calls, err)
		}
		code = "publisher_starting"
		start = time.Now()
		if _, err := client.SelectServiceRun(t.Context(), "service", "device"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 90*time.Second {
			t.Fatal("cold selection did not honor the activation budget", time.Since(start), err)
		}
	})
}
