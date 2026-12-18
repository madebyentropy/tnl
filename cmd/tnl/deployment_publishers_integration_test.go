package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// two installations in one supervisor must never share authority, target
// settings or certificates, even when both teams push the same project.
func TestIntegrationCLIInstalledHostsCrossTeamIsolation(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	f := newCLIWorkflow(t)
	for _, name := range []string{"TNL_SERVER", "TNL_TEAM", "TNL_ACCESS_TOKEN"} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	person := f.state(t, "person")
	f.loginPerson(t, person)
	session, err := openTeamSession(t.Context(), remoteFlags{ServerURL: f.url, StateDir: person}, "installed hosts", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	key, err := randomIdempotencyKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := session.Authenticated().Authority.CreateTeam(t.Context(), authorityv1.CreateTeamRequest{DisplayName: "other-team"}, key)
	if err != nil {
		t.Fatal(err)
	}
	teams := []string{session.Identity().PersonalTeamId, other.Id}
	root := t.TempDir()
	for _, args := range [][]string{{"init", "--quiet", root}, {"-C", root, "remote", "add", "origin", "https://example.test/same/project.git"}} {
		if output, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git fixture: %v %s", err, output)
		}
	}
	writeJSON := func(path string, value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	configuration := filepath.Join(root, "tnl.json")
	state := filepath.Join(t.TempDir(), "hosts")
	supervisor := filepath.Join(t.TempDir(), "supervisor")
	registry, err := installedjobs.Open(t.Context(), installedjobs.OpenOptions{Root: supervisor, User: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	var hosts []deployment.Host
	var jobIDs []string
	var applied []controlv1.AppliedProjectConfiguration
	for i, team := range teams {
		token := []string{"team-a-token", "team-b-token"}[i]
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				t.Error("publisher added application authorization")
			}
			_, _ = io.WriteString(w, token)
		}))
		t.Cleanup(target.Close)
		via := []string{"office-a", "office-b"}[i]
		writeJSON(configuration, map[string]any{"version": 1, "tnl": map[string]any{"server": f.url, "team": team, "environments": map[string]any{"production": map[string]any{"via": via, "services": map[string]any{
			"api": map[string]any{"http": map[string]any{"address": target.URL, "tls": map[string]any{"hostname": "example.com", "ca": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw}))}}, "access": "team"},
		}}}}})
		host := f.pairTeamHost(t, person, via, team, state)
		applied = append(applied, pushWorkflowEnvironment(t, configuration, person, "production"))
		job, err := registry.InstallHost(t.Context(), host, deployment.HostCertificates{}, false)
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, host)
		jobIDs = append(jobIDs, job.ID)
	}
	if applied[0].ProjectKey != applied[1].ProjectKey || *applied[0].AssignmentId == *applied[1].AssignmentId || jobIDs[0] == jobIDs[1] {
		t.Fatal("expected separate jobs for the same project on two teams")
	}
	for _, operation := range []string{"serve", "status", "unpair"} {
		err := run(t.Context(), []string{"publisher", operation, "--state-dir", state}, io.Discard, io.Discard)
		if hint := commandGuidanceOf(err); hint == nil || !strings.Contains(hint.message, "--name") || !strings.Contains(hint.message, "office-a, office-b") {
			t.Fatal("expected a choice between the two local installations", operation, err)
		}
	}
	inspect, err := pgx.Connect(t.Context(), f.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer inspect.Close(t.Context())
	start := func() func() {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		var result error
		go func() {
			defer close(done)
			result = runServiceServe(ctx, serviceServeCommand{systemStateFlags: systemStateFlags{SystemStateDir: supervisor, User: true}})
		}()
		stop := sync.OnceFunc(func() {
			t.Helper()
			cancel()
			select {
			case <-done:
				if result != nil {
					t.Error("host supervisor failed", result)
				}
			case <-time.After(20 * time.Second):
				t.Error("host supervisor did not join")
			}
		})
		t.Cleanup(stop)
		return stop
	}
	stop := start()
	ready := func() {
		t.Helper()
		workflowWait(t, 25*time.Second, func() bool {
			jobs, err := registry.List(t.Context())
			return err == nil && len(jobs) == 2 && jobs[0].Status.State == "ready" && jobs[1].Status.State == "ready"
		})
	}
	ready()
	type runState struct{ id, issuance, publisher string }
	current := func(index int) runState {
		t.Helper()
		var state runState
		if err := inspect.QueryRow(t.Context(), `SELECT id,certificate_issuance_id,publisher_identity_id FROM control.service_runs WHERE service_id=$1 AND closed_at IS NULL`, *applied[index].Services[0].ServiceId).Scan(&state.id, &state.issuance, &state.publisher); err != nil {
			t.Fatal(err)
		}
		return state
	}
	runs := []runState{current(0), current(1)}
	if runs[0].issuance == runs[1].issuance || runs[0].publisher == runs[1].publisher {
		t.Fatal("teams shared certificate issuance or process authority")
	}
	// real visitor connections verify each independent managed certificate and
	// each environment's independently assigned target.
	var visitorClients []*http.Client
	var visitorAddresses []string
	var visitorKeys [][]byte
	visitorJoined := make([]<-chan struct{}, len(teams))
	startVisitor := func(index int) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		ready, joined := f.command(t, ctx, cancel, []string{"--no-config", "connect", *applied[index].Services[0].ServiceId, "--team", teams[index], "--listen", visitorAddresses[index], "--server", f.url, "--state-dir", person}, connectorstream.ErrServiceConnection, clientcontrol.ErrNotFound)
		visitorJoined[index] = joined
		select {
		case <-ready:
		case <-time.After(25 * time.Second):
			t.Fatal("connector was not ready")
		}
	}
	joinVisitor := func(index int) {
		t.Helper()
		select {
		case <-visitorJoined[index]:
		case <-time.After(10 * time.Second):
			t.Fatal("old connector did not join after publisher termination")
		}
		if connection, err := net.DialTimeout("tcp", visitorAddresses[index], time.Second); err == nil {
			_ = connection.Close()
			t.Fatal("old connector listener survived publisher termination")
		}
	}
	for i := range teams {
		service, err := session.Authenticated().Control.GetService(t.Context(), *applied[i].Services[0].ServiceId)
		if err != nil {
			t.Fatal(err)
		}
		listener := workflowListen(t)
		address := listener.Addr().String()
		_ = listener.Close()
		client := workflowNativeHTTPClient(t, f, service.Endpoint.Hostname)
		visitorClients = append(visitorClients, client)
		visitorAddresses = append(visitorAddresses, address)
		startVisitor(i)
		var visitorKey []byte
		workflowWait(t, 10*time.Second, func() bool {
			response, err := client.Get("https://" + address + "/scoped")
			if err != nil {
				return false
			}
			defer response.Body.Close()
			body, _ := io.ReadAll(response.Body)
			if response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
				visitorKey = bytes.Clone(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
			}
			return response.StatusCode == 200 && string(body) == []string{"team-a-token", "team-b-token"}[i]
		})
		visitorKeys = append(visitorKeys, visitorKey)
	}
	if len(visitorKeys[0]) == 0 || len(visitorKeys[1]) == 0 || bytes.Equal(visitorKeys[0], visitorKeys[1]) {
		t.Fatal("teams shared a managed TLS key")
	}
	assertVisitor := func(index int, want string) {
		t.Helper()
		workflowWait(t, 10*time.Second, func() bool {
			response, err := visitorClients[index].Get("https://" + visitorAddresses[index] + "/scoped")
			if err != nil {
				return false
			}
			defer response.Body.Close()
			body, _ := io.ReadAll(response.Body)
			return response.StatusCode == 200 && string(body) == want && response.TLS != nil && len(response.TLS.PeerCertificates) > 0 && bytes.Equal(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo, visitorKeys[index])
		})
	}
	jobA := jobIDs[0]
	if err := registry.Stop(t.Context(), jobA); err != nil {
		t.Fatal(err)
	}
	stopCtx, cancelStop := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancelStop()
	if err := registry.WaitStopped(stopCtx, jobA); err != nil {
		t.Fatal(err)
	}
	joinVisitor(0)
	if current(1) != runs[1] {
		t.Fatal("stopping A changed B's publish run")
	}
	if err := registry.Start(t.Context(), jobA); err != nil {
		t.Fatal(err)
	}
	ready()
	startVisitor(0)
	if current(0).issuance != runs[0].issuance || current(0).publisher == runs[0].publisher || current(1) != runs[1] {
		t.Fatal("restarting A lost its certificate or restarted B")
	}
	beforeUpdate := current(0)
	replacementTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "updated-team-a")
	}))
	t.Cleanup(replacementTarget.Close)
	// pushing a revision for A changes its target while B keeps its exact run.
	var document map[string]any
	data, err := os.ReadFile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	tnl := document["tnl"].(map[string]any)
	tnl["team"] = teams[0]
	env := tnl["environments"].(map[string]any)["production"].(map[string]any)
	env["via"] = "office-a"
	service := env["services"].(map[string]any)["api"].(map[string]any)["http"].(map[string]any)
	service["address"] = replacementTarget.URL
	service["tls"].(map[string]any)["ca"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: replacementTarget.Certificate().Raw}))
	writeJSON(configuration, document)
	applied[0] = pushWorkflowEnvironment(t, configuration, person, "production")
	workflowWait(t, 35*time.Second, func() bool {
		var replacement string
		err := inspect.QueryRow(t.Context(), `SELECT id FROM control.service_runs WHERE service_id=$1 AND closed_at IS NULL AND state='ready' AND healthy`, *applied[0].Services[0].ServiceId).Scan(&replacement)
		return err == nil && replacement != beforeUpdate.id
	})
	if current(1) != runs[1] {
		t.Fatal("updating A restarted B")
	}
	if current(0).id == beforeUpdate.id {
		t.Fatal("A target update did not replace its assignment")
	}
	joinVisitor(0)
	startVisitor(0)
	assertVisitor(0, "updated-team-a")
	assertVisitor(1, "team-b-token")
	if err := registry.Stop(t.Context(), jobA); err != nil {
		t.Fatal(err)
	}
	if err := registry.WaitStopped(t.Context(), jobA); err != nil {
		t.Fatal(err)
	}
	cliCall(t, t.Context(), []string{"publisher", "unpair", "--state-dir", state, "--name", hosts[0].Name})
	if err := registry.Start(t.Context(), jobA); err != nil {
		t.Fatal(err)
	}
	workflowWait(t, 15*time.Second, func() bool {
		jobs, _ := registry.List(t.Context())
		for _, j := range jobs {
			if j.ID == jobA {
				return j.Status.State == "blocked"
			}
		}
		return false
	})
	if current(1) != runs[1] {
		t.Fatal("unpairing A restarted B")
	}
	joinVisitor(0)
	assertVisitor(1, "team-b-token")
	stop()
	joinVisitor(1)
	// the supervisor must not substitute B for the missing A installation.
	stop = start()
	workflowWait(t, 25*time.Second, func() bool {
		jobs, _ := registry.List(t.Context())
		blocked, healthy := false, false
		for _, j := range jobs {
			if j.ID == jobA {
				blocked = j.Status.State == "blocked"
			} else {
				healthy = j.Status.State == "ready"
			}
		}
		return blocked && healthy
	})
	if current(1).issuance != runs[1].issuance {
		t.Fatal("process restart replaced B's certificate files")
	}
	startVisitor(1)
	assertVisitor(1, "team-b-token")
	stop()
	joinVisitor(1)
	selected, err := deployment.SelectHost(state, "")
	if err != nil || selected.Name != hosts[1].Name || f.deploymentEnrollmentRequests.Load() != 0 {
		t.Fatal("remaining host lost its pairing or attempted enrollment", err)
	}
}
