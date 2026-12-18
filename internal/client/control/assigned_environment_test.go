package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestAssignedEnvironmentRetainsLargeServiceList(t *testing.T) {
	want := controlv1.AssignedEnvironment{AssignmentId: "ia_0123456789abcdefghijkl", Services: make([]controlv1.DeploymentPublisherServiceAssignment, 8193)}
	for i := range want.Services {
		name := fmt.Sprintf("service-%d", i)
		want.Services[i] = controlv1.DeploymentPublisherServiceAssignment{Service: name, ServiceId: fmt.Sprintf("svc_%022d", i),
			GrantId: "pgrant_0123456789abcdefghijkl", TrustRevision: 1, Configuration: controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.Postgres), Target: name + ".internal:5432"}}
	}
	body, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) <= maxResponseBytes {
		t.Fatal("fixture does not exceed the ordinary response budget")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer publisher" || r.URL.Path != "/v1/publisher/environment" || r.URL.RawQuery != "" {
			t.Error("assignment request lost publisher authentication")
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client(), "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.GetAssignedEnvironment(t.Context(), "publisher")
	if err != nil || got.AssignmentId != want.AssignmentId || len(got.Services) != len(want.Services) || got.Services[8192].ServiceId != want.Services[8192].ServiceId {
		t.Fatal("incomplete assignment response", len(got.Services), err)
	}
}
