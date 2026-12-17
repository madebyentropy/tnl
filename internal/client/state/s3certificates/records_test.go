package s3certificates

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
)

func TestConditionalRecords(t *testing.T) {
	// exercise the SDK's wire encoding, including quoted ETags, missing
	// objects, and preconditions on *both* create and replace.
	var body []byte
	var revision string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/private/certificates/record" {
			t.Errorf("unexpected object: %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		problem := func(status int, code string) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(status)
			fmt.Fprintf(w, "<Error><Code>%s</Code></Error>", code)
		}
		switch r.Method {
		case "GET":
			if revision == "" {
				problem(http.StatusNotFound, "NoSuchKey")
				return
			}
			w.Header().Set("ETag", revision)
			w.Write(body)
		case "PUT":
			create, replace := r.Header.Get("If-None-Match"), r.Header.Get("If-Match")
			if !(create == "*" && revision == "" && replace == "" ||
				create == "" && replace != "" && replace == revision) {
				problem(http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
			var err error
			body, err = io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			revision = fmt.Sprintf(`"%x"`, body)
			w.Header().Set("ETag", revision)
		default:
			t.Error("unexpected method", r.Method)
		}
	}))
	defer server.Close()
	records, err := New(aws.Config{Region: "us-west-2", Credentials: aws.AnonymousCredentials{}, HTTPClient: server.Client()}, "private", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const name = "record"
	if data, rev, err := records.Load(ctx, name, 32); err != nil || rev != "" || data != nil {
		t.Fatal("missing object was not recognized", err)
	}
	if err := records.Create(ctx, name, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := records.Create(ctx, name, []byte("second")); !errors.Is(err, certificatestore.ErrRecordChanged) {
		t.Fatal("duplicate creation", err)
	}
	_, rev, err := records.Load(ctx, name, 32)
	if err != nil || rev == "" {
		t.Fatal("revision missing", err)
	}
	if err := records.Replace(ctx, name, rev, []byte("current")); err != nil {
		t.Fatal(err)
	}
	if err := records.Replace(ctx, name, rev, []byte("stale")); !errors.Is(err, certificatestore.ErrRecordChanged) {
		t.Fatal("stale replacement", err)
	}
	if data, _, err := records.Load(ctx, name, 3); data != nil || !errors.Is(err, certificatestore.ErrPublisherStateConflict) {
		t.Fatal("unbounded read", err)
	}
	if data, next, err := records.Load(ctx, name, 32); err != nil || !bytes.Equal(data, []byte("current")) || next == rev {
		t.Fatal("stale writer changed object", err)
	}
}
