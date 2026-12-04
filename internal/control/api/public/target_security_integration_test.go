package public

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationTargetSecurityWirePreservesPolicyAndRejectsContradictions(t *testing.T) {
	f, session, _, team, _ := serviceFixture(t)
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	handler, err := NewHandler(Config{ControlURL: server.URL}, DatabaseStores(f.d), f.d, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", handler)
	client, err := clientcontrol.New(server.URL, server.Client(), credentials.AccessToken(session.AccessToken))
	if err != nil {
		t.Fatal(err)
	}
	for index, test := range []struct {
		name     string
		metadata *controlv1.TargetSecurity
		conflict bool
	}{
		{"omitted", nil, false},
		{"matching", &controlv1.TargetSecurity{AllowClassicalTls: true}, false},
		{"strict contradicts exception", &controlv1.TargetSecurity{}, true},
		{"plaintext contradicts classical", &controlv1.TargetSecurity{AllowPlaintext: true}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			name := "target-" + strconv.Itoa(index)
			body := &controlv1.ProjectServiceConfiguration{Target: "app",
				TargetSecurity: &controlv1.TargetSecurity{AllowClassicalTls: true}}
			saved, err := client.CreateService(t.Context(), team.ID, name, "target-security-"+test.name,
				controlv1.ServiceMetadata{TargetSecurity: test.metadata}, body)
			if test.conflict {
				if !errors.Is(err, clientcontrol.ErrStatusConflict) {
					t.Fatal("contradictory metadata replaced declared target policy", err)
				}
				return
			}
			if err != nil || saved.TargetSecurity == nil || !saved.TargetSecurity.AllowClassicalTls || saved.TargetSecurity.AllowPlaintext {
				t.Fatal("create request lost its independent target policy", err)
			}
			declaration, digest, err := client.GetServiceConfiguration(t.Context(), saved.Id)
			if err != nil || declaration.TargetSecurity == nil || !declaration.TargetSecurity.AllowClassicalTls {
				t.Fatal("saved declaration lost the target exception", err)
			}
			updated, err := client.ConfigureService(t.Context(), saved.Id, controlv1.UpdateServiceRequest{
				Protocol: saved.Protocol, ExpectedTrustRevision: saved.TrustRevision, PublisherPool: saved.PublisherPool,
				TargetSecurity: saved.TargetSecurity, Configuration: declaration, ExpectedConfigurationDigest: &digest})
			if err != nil || updated.TrustRevision != saved.TrustRevision || updated.TargetSecurity == nil || !updated.TargetSecurity.AllowClassicalTls {
				t.Fatal("unchanged declaration changed target trust", err)
			}
			declaration.TargetSecurity = nil
			if _, err := client.ConfigureService(t.Context(), saved.Id, controlv1.UpdateServiceRequest{
				Protocol: saved.Protocol, ExpectedTrustRevision: saved.TrustRevision, PublisherPool: saved.PublisherPool,
				TargetSecurity: saved.TargetSecurity, Configuration: declaration, ExpectedConfigurationDigest: &digest}); !errors.Is(err, clientcontrol.ErrStatusConflict) {
				t.Fatal("update accepted contradictory target policies", err)
			}
		})
	}
}
