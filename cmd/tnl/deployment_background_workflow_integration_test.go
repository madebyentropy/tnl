package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationCLIPairedHostSurvivesRenames(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	f := newCLIWorkflow(t)
	person := f.state(t, "person")
	f.loginPerson(t, person)
	session, err := openTeamSession(t.Context(), remoteFlags{ServerURL: f.url, StateDir: person}, "paired host rename", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	team, control := session.Identity().PersonalTeamId, session.Authenticated().Control
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "deployment replica") }))
	defer target.Close()
	host := f.pairHost(t, person, "office")
	applied, err := control.ApplyProjectConfiguration(t.Context(), "background", controlv1.ApplyProjectConfigurationRequest{
		TeamId: team, Deployment: "production", Via: new("office"),
		Source:              &controlv1.GitProjectSource{GitOrigin: "https://example.test/example.git", ConfigurationPath: "tnl.yml"},
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{"api": "http"},
		Configuration: controlv1.ProjectConfiguration{
			Settings: &controlv1.DeploymentSettings{},
			Services: map[string]controlv1.ProjectServiceConfiguration{"api": {Target: target.URL, Access: &controlv1.ProjectServiceAccess{Team: true}}},
			Webhooks: map[string]controlv1.ProjectWebhook{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cliCall(t, t.Context(), []string{"--no-config", "integration", "rename", "office", "warehouse", "--server", f.url, "--team", team, "--state-dir", person})
	renamed, err := control.RenameDeployment(t.Context(), "background", "production", controlv1.RenameDeploymentRequest{TeamId: team, Name: "live", ExpectedRevision: applied.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if renamed.Revision <= applied.Revision {
		t.Fatal("selector rename did not advance the project revision")
	}
	readLocal := func() deployment.HostStatus {
		t.Helper()
		data := cliCall(t, t.Context(), []string{"publisher", "status", "--state-dir", host.StateDir, "--output=json"})
		var status deployment.HostStatus
		if err := json.Unmarshal(data, &status); err != nil || status.Name != "office" {
			t.Fatal("local name changed after rename", err)
		}
		return status
	}
	var previous string
	for range 2 {
		work, stop := context.WithCancel(t.Context())
		_, stopped := f.command(t, work, stop, serveHostArgs(host))
		workflowWait(t, 25*time.Second, func() bool {
			status, err := control.GetProjectConfiguration(t.Context(), team, "background", "live")
			if err != nil || status.Via == nil || *status.Via != "warehouse" || status.AssignmentId == nil || *status.AssignmentId != *applied.AssignmentId || status.Publishers == nil {
				return false
			}
			local := readLocal()
			if len(local.Processes) != 1 || local.Processes[0].State != "ready" {
				return false
			}
			for _, p := range *status.Publishers {
				if p.State == "ready" && p.Publisher != nil && *p.Publisher != previous && *p.Publisher == local.Processes[0].Publisher {
					previous = *p.Publisher
					return true
				}
			}
			return false
		})
		service, err := control.GetService(t.Context(), *applied.Services[0].ServiceId)
		if err != nil {
			t.Fatal(err)
		}
		listener := workflowListen(t)
		address := listener.Addr().String()
		_ = listener.Close()
		ctx, cancel := context.WithCancel(t.Context())
		_, joined := f.command(t, ctx, cancel, []string{"--no-config", "connect", service.Id, "--team", team, "--server", f.url, "--state-dir", person, "--listen", address})
		client := workflowNativeHTTPClient(t, f, service.Endpoint.Hostname)
		workflowWait(t, 10*time.Second, func() bool {
			response, err := client.Get("https://" + address + "/deployment")
			if err != nil {
				return false
			}
			defer response.Body.Close()
			data, _ := io.ReadAll(response.Body)
			return response.StatusCode == http.StatusOK && string(data) == "deployment replica"
		})
		cancel()
		<-joined
		stop()
		<-stopped
		if len(readLocal().Processes) != 0 {
			t.Fatal("local status reported a stopped publisher")
		}
		var auth struct{ Status, Source string }
		data := cliCall(t, t.Context(), []string{"--no-config", "auth", "status", "--state-dir", host.StateDir, "--server", f.url, "--output=json"})
		if json.Unmarshal(data, &auth) != nil || auth.Status != "unauthenticated" || auth.Source != "none" {
			t.Fatal("paired host acquired a person session")
		}
		if _, err := os.Stat(filepath.Join(host.StateDir, ".tnl", "local", "project.json")); !os.IsNotExist(err) {
			t.Fatal("paired publisher entered browser preparation", err)
		}
	}
	if f.deploymentEnrollmentRequests.Load() != 0 {
		t.Fatal("paired publisher tried to enroll")
	}
}
