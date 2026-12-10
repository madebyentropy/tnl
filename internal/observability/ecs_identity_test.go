//go:build !js || !wasm

package observability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type metadataTransport func(*http.Request) (*http.Response, error)

func (f metadataTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestECSTaskIdentityUsesOnlyBoundedMetadata(t *testing.T) {
	const uri = "http://169.254.170.2/v4/fixture"
	const id = "0123456789abcdef0123456789abcdef"
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := readECSTaskAttribute(ctx, uri, metadataTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != uri+"/task" || r.Method != http.MethodGet || len(r.Header) != 0 {
			t.Fatal("metadata request changed authority or sent headers", r)
		}
		if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > time.Second {
			t.Fatal("metadata request has no bounded deadline")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"TaskARN":"arn:aws:ecs:us-west-1:405474549090:task/workers/` + id + `"}`))}, nil
	}))
	if len(got) != 1 || string(got[0].Key) != "aws.ecs.task.id" || got[0].Value.AsString() != id {
		t.Fatal("wrong task identity", got)
	}
	for _, endpoint := range []string{"", "https://169.254.170.2/v4/x", "http://example.test/v4/x", "http://169.254.170.2:80/v4/x", "http://secret@169.254.170.2/v4/x", uri + "?token=secret", uri + "#fragment", "http://169.254.170.2/v3/x"} {
		if got := readECSTaskAttribute(ctx, endpoint, metadataTransport(func(*http.Request) (*http.Response, error) {
			t.Fatal("invalid metadata endpoint made a request", endpoint)
			return nil, nil
		})); got != nil {
			t.Fatal("invalid endpoint produced identity")
		}
	}
}

func TestECSTaskIdentityOmitsMissingMalformedAndRedirectedMetadata(t *testing.T) {
	for _, body := range []string{
		`{`, `{}`, `{"TaskARN":"secret"}`,
		`{"TaskARN":"arn:aws:ecs:invalid/task/0123456789abcdef0123456789abcdef"}`,
		`{"TaskARN":"arn:aws:ecs:us-west-1:405474549090:task/workers/0123456789abcdef0123456789abcdef"} trailing`,
		strings.Repeat(" ", 64<<10) + `{}`,
	} {
		if got := readECSTaskAttribute(context.Background(), "http://169.254.170.2/v4/x", metadataTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})); got != nil {
			t.Fatal("malformed metadata produced identity")
		}
	}
	for _, status := range []int{302, 404, 503} {
		calls := 0
		got := readECSTaskAttribute(context.Background(), "http://169.254.170.2/v4/x", metadataTransport(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: status, Header: http.Header{"Location": {"http://example.test/secret"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}))
		if got != nil || calls != 1 {
			t.Fatal("metadata failure followed redirect or produced identity", status)
		}
	}
	cause := errors.New("unavailable")
	if got := readECSTaskAttribute(context.Background(), "http://169.254.170.2/v4/x", metadataTransport(func(*http.Request) (*http.Response, error) { return nil, cause })); got != nil {
		t.Fatal("metadata failure produced identity")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := readECSTaskAttribute(ctx, "http://169.254.170.2/v4/x", metadataTransport(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})); got != nil {
		t.Fatal("canceled metadata produced identity")
	}
}
