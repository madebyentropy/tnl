package local

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/publisher/identity/publishingtest"
)

func TestSDKPublisherUsesPairingAndJoinsOnEOF(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	origin := publishingtest.AppControl(t)
	options := Options{Directory: t.TempDir(), StateDir: filepath.Join(t.TempDir(), "state")}
	host := deployment.Host{Name: "office", StateDir: options.StateDir}
	if _, err := host.Pair(ctx, origin, "acme", ""); err != nil {
		t.Fatal(err)
	}
	// an earlier native SDK may have left a sealed slot under this root.
	// it is neither a fallback credential nor a place to save a process key.
	slot := filepath.Join(options.StateDir, "sdk-publisher-default.sealed")
	if err := os.WriteFile(slot, []byte("retired"), 0600); err != nil {
		t.Fatal(err)
	}
	start := func(selection SDKSelection, wantReady bool) sdkPublisherReady {
		t.Helper()
		input, send, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		receive, output := io.Pipe()
		defer send.Close()
		defer receive.Close()
		done := make(chan error, 1)
		go func() {
			defer output.Close()
			done <- ServeSDKPublisher(ctx, options, selection, input, output)
		}()
		var message sdkPublisherReady
		err = json.NewDecoder(receive).Decode(&message)
		if !wantReady {
			if !errors.Is(err, io.EOF) || <-done == nil {
				t.Fatal("rejected startup returned an owner", err)
			}
			return message
		}
		if err != nil || message.Type != "ready" || message.ControlURL != origin || message.Publisher == "" ||
			message.Environment != "dpl_0123456789abcdefghijkl" || message.Endpoint.Scope != "owner" || !Available(ctx, message.Endpoint) {
			t.Fatal("invalid private endpoint", err)
		}
		if err := host.Unpair(ctx); !errors.Is(err, deployment.ErrHostRunning) {
			t.Fatal("live app publisher lost its pairing", err)
		}
		paths, err := filepath.Glob(filepath.Join(options.StateDir, "runtime", "sdk-publisher-*", "runtime", "*.json"))
		if err != nil || len(paths) != 0 {
			t.Fatal("owner capability was written to a discovery descriptor", err)
		}
		_ = send.Close()
		if err := <-done; err != nil || Available(ctx, message.Endpoint) {
			t.Fatal("owner did not join on EOF", err)
		}
		entries, err := os.ReadDir(filepath.Join(options.StateDir, "runtime"))
		if err != nil || len(entries) != 0 {
			t.Fatal("private journal survived publisher exit", err)
		}
		return message
	}
	selection := SDKSelection{Project: "acme/example", Environment: "production", Integration: "office", ControlURL: origin}
	for _, invalid := range []SDKSelection{
		{Project: "acme/example", Environment: "production", ControlURL: "https://other.example"},
		{Project: "acme/example", Environment: "production", Integration: "missing"},
		{Project: "other/example", Environment: "production"},
		{Project: "acme/other", Environment: "production"},
		{Project: "acme/example", Environment: "staging"},
		{Project: "acme/example", Environment: "local"},
	} {
		start(invalid, false)
	}
	first := start(selection, true)
	selection.Integration, selection.ControlURL = "", ""
	second := start(selection, true)
	if first.Publisher == second.Publisher || first.Endpoint.OwnerId == second.Endpoint.OwnerId {
		t.Fatal("reopen reused the previous publisher or app owner")
	}
	if err := host.Unpair(ctx); err != nil {
		t.Fatal(err)
	}
	start(selection, false)
	if data, err := os.ReadFile(slot); err != nil || string(data) != "retired" {
		t.Fatal("changed an old publisher slot", err)
	}
}
