package email

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/httpclient"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
)

func TestInvitationDeliveryRequiresHybridTLSBeforeSecrets(t *testing.T) {
	for _, hybrid := range []bool{false, true} {
		mode := "classical"
		if hybrid {
			mode = "hybrid"
		}
		t.Run(mode, func(t *testing.T) {
			var admitted atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				admitted.Add(1)
				if r.Header.Get("Authorization") != "Bearer fixture-webhook-secret" ||
					r.TLS == nil || r.TLS.CurveID != tls.X25519MLKEM768 || r.TLS.DidResume {
					t.Error("invitation credential escaped the hybrid TLS boundary")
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
			store := &storeStub{job: controlstate.EmailDelivery{
				ID: "ivt_0123456789abcdefghijkl",
				Payload: authorityv1.EmailDeliveryRequest{
					DeliveryId: "ivt_0123456789abcdefghijkl", Type: authorityv1.TeamInvitation,
					To: "fixture@example.test", Data: authorityv1.TeamInvitationEmail{Secret: "private-invitation"},
				},
			}}
			worker, err := New(store, server.URL, "fixture-webhook-secret", server.Client())
			if err != nil {
				t.Fatal(err)
			}
			defer worker.client.CloseIdleConnections()
			ctx := httpclient.WithClassicalControlTLS(t.Context(), true)
			if _, err := worker.Process(ctx); err != nil {
				t.Fatal(err)
			}
			wantStatus, wantAdmitted := 0, int32(0)
			if hybrid {
				wantStatus, wantAdmitted = http.StatusNoContent, 1
			}
			if admitted.Load() != wantAdmitted || store.result != controlstate.InvitationEmailOutcome(wantStatus) {
				t.Fatalf("invitation request count=%d, want %d", admitted.Load(), wantAdmitted)
			}
		})
	}
}
