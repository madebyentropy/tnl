package main

import (
	"bytes"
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
	"github.com/madebyentropy/tnl/internal/publisher/toolbar"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationCLIPersistentDemoUsesSavedService(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	f := newCLIWorkflow(t)
	t.Setenv("TNL_DEMO_LABEL", "aws:us-east-1")
	person, task := f.state(t, "person"), f.state(t, "demo")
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
		"services": map[string]any{"probe": map[string]any{"protocol": "http"}},
		"deployments": map[string]any{"uptime": map[string]any{"targets": map[string]any{
			"probe": map[string]any{"address": "http://127.0.0.1:1", "public": true, "http": map[string]any{"access": "anonymous"}},
		}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var applied controlv1.AppliedProjectConfiguration
	if err := json.Unmarshal(cliCall(t, t.Context(), []string{"--config", config, "apply", "--deployment", "uptime", "--state-dir", person, "--output=json"}), &applied); err != nil {
		t.Fatal(err)
	}
	if len(applied.Services) != 1 || applied.Services[0].ServiceId == nil {
		t.Fatal(applied)
	}
	serviceID := *applied.Services[0].ServiceId
	saved, err := session.Authenticated().Control.GetService(t.Context(), serviceID)
	if err != nil || saved.Endpoint == nil {
		t.Fatal(err)
	}
	credential := filepath.Join(t.TempDir(), "demo.json")
	cliCall(t, t.Context(), []string{"--config", config, "publisher", "provision", "--deployment", "uptime", "--service", "probe", "--instance", "uptime-1", "--output-file", credential, "--state-dir", person})
	key, err := os.ReadFile(credential)
	if err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(t.TempDir(), "identity")
	client := &http.Client{Timeout: 5 * time.Second}
	var previousRun string
	for restart := range 2 {
		args := []string{"--no-config", "publisher", "serve", "--server", f.url, "--deployment", "uptime", "--project-key", applied.ProjectKey,
			"--instance", "uptime-1", "--state-dir", task, "--identity-dir", identity, "--demo"}
		if restart == 0 {
			args = append(args, "--identity-file", credential)
		}
		ctx, stop := context.WithCancel(t.Context())
		ready, joined := f.command(t, ctx, stop, args)
		select {
		case <-ready:
		case <-time.After(30 * time.Second):
			t.Fatal("demo not ready")
		}
		origin := "https://" + saved.Endpoint.Hostname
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
		response, err = client.Get(origin)
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		_, script := toolbar.Script()
		if err != nil || !strings.Contains(string(page), script) {
			t.Fatal("inline demo missing real toolbar", err)
		}
		stop()
		select {
		case <-joined:
		case <-time.After(15 * time.Second):
			t.Fatal("demo did not join")
		}
		current, err := session.Authenticated().Control.GetService(t.Context(), serviceID)
		if err != nil || current.Endpoint == nil || current.Endpoint.Hostname != saved.Endpoint.Hostname {
			t.Fatal("demo lost saved URL", err)
		}
		after, err := os.ReadFile(credential)
		if err != nil || !bytes.Equal(after, key) {
			t.Fatal("demo changed identity", err)
		}
	}
}
