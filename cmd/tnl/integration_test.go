package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationCLIPairsHostOutsideProject(t *testing.T) {
	var calls atomic.Int32
	const ref = "setup_0123456789abcdefghijkl"
	const registration = "int_0123456789abcdefghijkl"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := "https://" + r.Host
		var body controlv1.IntegrationInstallation
		if r.URL.Path != "/v1/integration-setups" || r.Header.Get("Authorization") != "" ||
			json.NewDecoder(r.Body).Decode(&body) != nil || body.Team != "shop" || body.IntegrationId != registration || body.Spec.Name != "office" {
			t.Error("unexpected host request")
			w.WriteHeader(400)
			return
		}
		if _, err := integrationproof.VerifyHostInstallation(origin, body, time.Now()); err != nil {
			t.Error(err)
			w.WriteHeader(403)
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(controlv1.IntegrationReference{Reference: ref, SetupUrl: origin + "/setup/host/" + ref, ApproveBefore: time.Now().Add(time.Hour)})
	}))
	defer server.Close()
	original := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = original }()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tnl.json"), []byte("invalid project"), 0600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "host state")
	args := []string{"--no-telemetry", "--cwd", dir, "publisher", "pair", "office", "--team", "shop", "--server", server.URL, "--registration", registration, "--state-dir", root}
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), args, &stdout, &stderr); err != nil || stderr.Len() != 0 || !strings.Contains(stdout.String(), server.URL+"/setup/host/"+ref) || !strings.Contains(stdout.String(), "sha256:") || !strings.Contains(stdout.String(), "tnl publisher serve --state-dir") {
		t.Fatal("pair", err, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if err := run(t.Context(), append(args, "--output=json"), &stdout, &stderr); err != nil || !json.Valid(stdout.Bytes()) || calls.Load() != 1 {
		t.Fatal("repeat pairing", err, calls.Load())
	}
	key := filepath.Join(root, "integrations", "office", "installation.key")
	local := func(action string, extra ...string) error {
		stdout.Reset()
		return run(t.Context(), append([]string{"--no-telemetry", "--cwd", dir, "publisher", action, "--state-dir", root}, extra...), &stdout, &stderr)
	}
	if err := local("status", "--output=json"); err != nil || !strings.Contains(stdout.String(), `"processes":[]`) ||
		!strings.Contains(stdout.String(), `"name":"office"`) || strings.Contains(stdout.String(), ref) || calls.Load() != 1 {
		t.Fatal("local status must not register a process or print setup credentials", err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), args, &stdout, &stderr); err == nil || calls.Load() != 1 {
		t.Fatal("missing key was silently replaced")
	}
	if err := local("unpair"); err != nil {
		t.Fatal(err)
	}
	if err := local("serve"); err == nil || calls.Load() != 1 {
		t.Fatal("unpaired host tried to register")
	}
}

func TestIntegrationCreationPrompts(t *testing.T) {
	var diagnostics bytes.Buffer
	f := integrationCreateCommand{Account: "123456789012", Region: "us-west-2"}
	spec, err := f.specification(t.Context(), strings.NewReader("1\n2\nshared\n"), true, &diagnostics)
	if err != nil || spec.Name != "shared" || spec.Provider != "aws" || spec.Compute != "ecs" {
		t.Fatal("interactive setup", spec, err)
	}
	text := diagnostics.String()
	for _, part := range []string{"Where should publishers run?", f.Account, f.Region, "How should publishers run?", "Integration name"} {
		var ok bool
		_, text, ok = strings.Cut(text, part)
		if !ok {
			t.Fatalf("missing or misplaced %q in %s", part, diagnostics.String())
		}
	}
	f = integrationCreateCommand{}
	spec, err = f.specification(t.Context(), strings.NewReader("host\noffice\n"), true, &diagnostics)
	if err != nil || spec.Name != "office" || spec.Compute != "host" || spec.AccountId != "" {
		t.Fatal("host setup", spec, err)
	}
	for _, bad := range []integrationCreateCommand{
		{Provider: "host", Name: "office", Compute: "ecs"},
		{Provider: "aws", Name: "shared"},
		{Provider: "host"},
		{Provider: "aws", Name: "shared", Compute: "microvm", Account: "invalid", Region: "us-west-2"},
	} {
		diagnostics.Reset()
		if _, err := bad.specification(t.Context(), strings.NewReader(""), false, &diagnostics); err == nil || diagnostics.Len() != 0 {
			t.Fatal("invalid noninteractive creation prompted or succeeded")
		}
	}
}

func TestIntegrationCLIUsesSelectedServerAndImmutableID(t *testing.T) {
	var mu sync.Mutex
	const id = "int_0123456789abcdefghijkl"
	var item controlv1.Integration
	var setup string
	var reads int
	var denyNextPage bool
	run := policyDiagnosticCLI(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Query().Get("team_id") != policyDiagnosticTeam {
			t.Error("lost team selection")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/integrations":
			if err := json.NewDecoder(r.Body).Decode(&item.Spec); err != nil {
				t.Error(err)
			}
			item.IntegrationId, item.TeamId = id, policyDiagnosticTeam
			setup = "https://" + r.Host + "/setup/aws/" + id
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(item)
		case "GET /v1/integrations":
			reads++
			page := controlv1.IntegrationPage{Integrations: []controlv1.Integration{item}}
			if r.URL.Query().Get("cursor") == "" {
				page = controlv1.IntegrationPage{Integrations: []controlv1.Integration{}, NextCursor: new("second")}
			}
			_ = json.NewEncoder(w).Encode(page)
		case "GET /v1/integrations/" + id + "/publishers":
			switch r.URL.Query().Get("cursor") {
			case "":
				_, _ = w.Write([]byte(`{"publishers":[{"publisher":"p-aaaaaaaaaaaa","state":"ready","services":3,"connections":6}],"next_cursor":"a+b/c"}`))
			case "a+b/c":
				if denyNextPage {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(controlv1.Problem{Code: controlv1.Forbidden})
					return
				}
				_, _ = w.Write([]byte(`{"publishers":[{"publisher":"p-bbbbbbbbbbbb","state":"idle","services":0,"connections":0}]}`))
			default:
				t.Error("changed publisher cursor")
				w.WriteHeader(400)
			}
		case "PATCH /v1/integrations/" + id:
			var body controlv1.RenameIntegrationJSONRequestBody
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			item.Spec.Name = body.Name
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected integration operation: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	})
	out, diag, err := run("integration", "create", "shared", "--provider", "aws", "--compute", "microvm", "--account", "123456789012", "--region", "us-west-2", "--no-open")
	mu.Lock()
	if err != nil || diag != "" || setup == "" || !strings.Contains(out, setup) || !strings.Contains(out, "pending") || reads != 0 ||
		item.Spec.Compute != "microvm" || item.Spec.Region != "us-west-2" || item.Spec.AccountId != "123456789012" {
		t.Errorf("create must return the setup URL without polling: %q %q %v", out, diag, err)
	}
	mu.Unlock()
	out, diag, err = run("integration", "list")
	if err != nil || diag != "" || !strings.Contains(out, "NAME") || !strings.Contains(out, "shared") || !strings.Contains(out, "microvm") || strings.Contains(out, id) {
		t.Fatal("list", out, diag, err)
	}
	if _, diag, err = run("integration", "rename", "shared", "production"); err != nil {
		t.Fatal(diag, err)
	}
	out, diag, err = run("integration", "show", "production", "--output=json")
	var shown struct {
		controlv1.Integration
		SetupURL string `json:"setup_url"`
	}
	if err != nil || json.Unmarshal([]byte(out), &shown) != nil || shown.Spec.Name != "production" || shown.SetupURL != setup || shown.IntegrationId != id {
		t.Fatal("show after rename", out, diag, err)
	}
	out, diag, err = run("integration", "publishers", "production")
	if err != nil || diag != "" || strings.Join(strings.Fields(out), " ") != "PUBLISHER STATUS SERVICES CONNECTIONS p-aaaaaaaaaaaa ready 3 6 p-bbbbbbbbbbbb idle 0 0" {
		t.Fatal("publisher pages after rename", out, diag, err)
	}
	mu.Lock()
	denyNextPage = true
	mu.Unlock()
	out, diag, err = run("integration", "publishers", "production")
	if err == nil || out != "" || !strings.Contains(diag, "Only team administrators") {
		t.Fatal("lost permission while paging: expected guidance without a partial list", out, diag, err)
	}
}
