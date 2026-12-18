package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/demo"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/publisher/toolbar"
)

func TestIntegrationCLIPersistentDemoUsesSavedService(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	f := newCLIWorkflow(t)
	person := f.state(t, "person")
	f.loginPerson(t, person)
	session, err := openTeamSession(t.Context(), remoteFlags{ServerURL: f.url, StateDir: person}, "demo workflow", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	root := t.TempDir()
	for _, args := range [][]string{{"init", "--quiet", root}, {"-C", root, "remote", "add", "origin", "https://example.test/cli/demo.git"}} {
		if output, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatal(err, string(output))
		}
	}
	config := filepath.Join(root, "tnl.json")
	raw, err := json.Marshal(map[string]any{"version": 1, "tnl": map[string]any{
		"server": f.url, "team": session.Identity().PersonalTeamId,
		"environments": map[string]any{"uptime": map[string]any{"via": "demo", "services": map[string]any{
			"probe": map[string]any{"public": true, "http": map[string]any{"address": "http://127.0.0.1:1", "access": "anonymous"}},
		}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	host := f.pairHost(t, person, "demo")
	applied := pushWorkflowEnvironment(t, config, person, "uptime")
	if len(applied.Services) != 1 || applied.Services[0].ServiceId == nil {
		t.Fatal(applied)
	}
	serviceID := *applied.Services[0].ServiceId
	saved, err := session.Authenticated().Control.GetService(t.Context(), serviceID)
	if err != nil || saved.Endpoint == nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	var previousRun, previousPublisher string
	for range 2 {
		runtime, err := host.Runtime(t.Context(), deployment.HostCertificates{})
		if err != nil {
			t.Fatal(err)
		}
		runtime.Demo = &demo.Options{Label: "aws:us-east-1"}
		ready := make(chan string, 1)
		failed := make(chan error, 1)
		runtime.PublicationFailed = func(_ string, err error) {
			select {
			case failed <- err:
			default:
			}
		}
		runtime.Observe = func(s deployment.IntegrationStatus) {
			if s.Current && s.Ready == 1 {
				select {
				case ready <- s.DisplayID:
				default:
				}
			}
		}
		ctx, stop := context.WithCancel(t.Context())
		joined := make(chan struct{})
		var result error
		go func() {
			defer close(joined)
			result = runtime.Serve(ctx)
		}()
		t.Cleanup(func() {
			stop()
			select {
			case <-joined:
			case <-time.After(15 * time.Second):
				t.Error("demo did not join")
			}
		})
		select {
		case publisher := <-ready:
			if publisher == previousPublisher {
				t.Fatal("demo reused its process identity")
			}
			previousPublisher = publisher
		case <-joined:
			t.Fatal("demo exited before readiness", result)
		case err := <-failed:
			t.Fatal("demo publication failed", err)
		case <-time.After(30 * time.Second):
			t.Fatal("demo not ready")
		}
		origin := "https://" + saved.Endpoint.Hostname
		// the ingress routing table follows the publisher's ready heartbeat.
		// wait for the page before sending the challenge once.
		var page []byte
		workflowWait(t, 10*time.Second, func() bool {
			response, err := client.Get(origin)
			if err != nil {
				return false
			}
			defer response.Body.Close()
			page, err = io.ReadAll(response.Body)
			return err == nil && response.StatusCode == http.StatusOK
		})
		_, script := toolbar.Script()
		if !strings.Contains(string(page), script) {
			t.Fatal("inline demo missing real toolbar")
		}
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/ping?challenge=fresh-123", nil)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		var state demo.State
		err = json.NewDecoder(response.Body).Decode(&state)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != 200 || state.Challenge != "fresh-123" || state.PublisherLabel != "aws:us-east-1" ||
			state.NetworkPath == nil || state.NetworkPath.ServiceID != serviceID || state.NetworkPath.ServiceRunID == previousRun ||
			state.PublicURL != origin || len(state.PublisherConnections) != 2 || state.PublisherConnections[0].State != "ready" || state.PublisherConnections[1].State != "ready" {
			t.Fatal(response.StatusCode, state, err)
		}
		previousRun = state.NetworkPath.ServiceRunID
		stop()
		select {
		case <-joined:
			if result != nil {
				t.Fatal(result)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("demo did not join")
		}
		current, err := session.Authenticated().Control.GetService(t.Context(), serviceID)
		if err != nil || current.Endpoint == nil || current.Endpoint.Hostname != saved.Endpoint.Hostname {
			t.Fatal("demo lost saved URL", err)
		}
	}
}
