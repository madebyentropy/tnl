package telemetry

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/naming"
	api "github.com/madebyentropy/tnl/pkg/api/integrations/telemetry/v1"
)

func TestTelemetryRequiresHybridTLSBeforeInstallationData(t *testing.T) {
	for _, hybrid := range []bool{false, true} {
		mode := "classical"
		if hybrid {
			mode = "hybrid"
		}
		t.Run(mode, func(t *testing.T) {
			var admitted atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				admitted.Add(1)
				data, err := io.ReadAll(r.Body)
				if err != nil || api.ValidateBatch(data) != nil || r.TLS == nil ||
					r.TLS.CurveID != tls.X25519MLKEM768 || r.TLS.DidResume {
					t.Error("installation-linked data escaped the hybrid TLS boundary")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{}
			if !hybrid {
				server.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			server.StartTLS()
			defer server.Close()
			root := filepath.Join(t.TempDir(), "state")
			state, err := clientstate.OpenWithOptions(t.Context(), root, clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Close(); err != nil {
				t.Fatal(err)
			}
			// use the actual constructor and socket, not collectorForTest's
			// explicit response double. prepare state outside its setup budget.
			ctx := httpclient.WithClassicalControlTLS(t.Context(), true)
			collector, err := New(ctx, Config{
				Root: root, Protection: clientstate.ProtectionFile, Client: server.Client(),
				Endpoint: server.URL, Interval: time.Hour, Notice: func(Notice) error { return nil },
				Metadata: &api.Client{Version: "test", Os: "linux", Arch: "arm64"},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer collector.Close(context.Background())
			collector.ReportFor(naming.DefaultControlURL, Command(api.CommandOutcome{Command: "publish", Outcome: api.Succeeded}))
			flushForTest(t, collector)
			rows, err := collector.state.PendingTelemetryEvents(t.Context(), 25)
			if err != nil {
				t.Fatal(err)
			}
			wantAdmitted := int32(0)
			if hybrid {
				wantAdmitted = 1
			}
			if admitted.Load() != wantAdmitted {
				t.Fatalf("installation-linked requests=%d, want %d", admitted.Load(), wantAdmitted)
			}
			if hybrid && len(rows) != 0 {
				t.Fatal("verified delivery left a pending event")
			}
		})
	}
}
