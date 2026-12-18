package main

import (
	"bytes"
	"encoding/json"
	"io"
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
	"go.yaml.in/yaml/v3"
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
		_ = json.NewEncoder(w).Encode(controlv1.IntegrationReference{Reference: ref, SetupUrl: origin + "/setup/" + ref, ApproveBefore: time.Now().Add(time.Hour)})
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
	if err := run(t.Context(), args, &stdout, &stderr); err != nil || stderr.Len() != 0 || !strings.Contains(stdout.String(), server.URL+"/setup/"+ref) || !strings.Contains(stdout.String(), "sha256:") || !strings.Contains(stdout.String(), "tnl publisher serve --state-dir") {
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
	spec, err := f.specification(t.Context(), strings.NewReader("1\n1\nshared\n"), true, &diagnostics)
	if err != nil || spec.Name != "shared" || spec.Provider != "aws" || spec.Compute != "ecs" {
		t.Fatal("interactive setup", spec, err)
	}
	text := diagnostics.String()
	for _, part := range []string{"Where should publishers run?", "How do you want to deploy?", f.Account, f.Region, "Integration name"} {
		var ok bool
		_, text, ok = strings.Cut(text, part)
		if !ok {
			t.Fatalf("missing or misplaced %q in %s", part, diagnostics.String())
		}
	}
	f = integrationCreateCommand{}
	diagnostics.Reset()
	spec, err = f.specification(t.Context(), strings.NewReader("aws\n3\nshared\n"), true, &diagnostics)
	if err != nil || spec.Name != "shared" || f.Generate != "pulumi" || spec.AccountId != "" || strings.Contains(diagnostics.String(), "AWS profile") {
		t.Fatal("generation asked for an AWS account", diagnostics.String(), err)
	}
	f = integrationCreateCommand{}
	spec, err = f.specification(t.Context(), strings.NewReader("host\noffice\n"), true, &diagnostics)
	if err != nil || spec.Name != "office" || spec.Compute != "host" || spec.AccountId != "" {
		t.Fatal("host setup", spec, err)
	}
	for _, bad := range []integrationCreateCommand{
		{Provider: "host", Name: "office", Profile: "work"},
		{Provider: "aws"},
		{Provider: "host"},
		{Provider: "aws", Name: "shared", Account: "invalid", Region: "us-west-2"},
		{Provider: "host", Name: "office", Generate: "terraform"},
		{Provider: "aws", Name: "shared", OutputDir: "infra"},
		{Provider: "aws", Name: "shared", AWSCatalog: "regions.json"},
		{Name: "shared", Generate: "pulumi", Profile: "work"},
	} {
		diagnostics.Reset()
		if _, err := bad.specification(t.Context(), strings.NewReader(""), false, &diagnostics); err == nil || diagnostics.Len() != 0 {
			t.Fatal("invalid noninteractive creation prompted or succeeded")
		}
	}
}

func TestIntegrationOfflineCatalog(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TNL_STATE_DIR", filepath.Join(root, "unused-state"))
	t.Setenv("AWS_PROFILE", "missing")
	const origin = "https://control.example.test"
	west, east := strings.Repeat("1", 64), strings.Repeat("2", 64)
	catalog := map[string]map[string]string{
		"us-west-2": {"bucket": "tnl-west", "repository": "west", "image": west, "pairing": east, "launcher": west},
		"us-east-1": {"bucket": "tnl-east", "repository": "east", "image": east, "pairing": west, "launcher": east,
			"repository_account": "123456789012", "control_role": "arn:aws:iam::123456789012:role/control"},
	}
	save := func() {
		data, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "builds.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save()
	var first []byte
	for _, kind := range []string{"terraform", "cloudformation", "pulumi"} {
		var out, diag bytes.Buffer
		args := []string{"--cwd", root, "integration", "create", "office", "--generate", kind, "--output-dir", kind, "--server", origin, "--aws-catalog", "builds.json"}
		if err := run(t.Context(), args, &out, &diag); err != nil || !strings.Contains(out.String(), "us-east-1, us-west-2") {
			t.Fatal(err, out.String(), diag.String())
		}
		stack := "stack.yaml"
		if kind == "cloudformation" {
			stack = "tnl-office.yaml"
		}
		body, err := os.ReadFile(filepath.Join(root, kind, stack))
		if err != nil || first != nil && !bytes.Equal(first, body) {
			t.Fatal("inconsistent regional template", kind, err)
		}
		first = body
	}
	var doc struct {
		Parameters map[string]struct {
			AllowedValues []string `yaml:"AllowedValues"`
		} `yaml:"Parameters"`
		Mappings map[string]map[string]map[string]string `yaml:"Mappings"`
	}
	if err := yaml.Unmarshal(first, &doc); err != nil {
		t.Fatal(err)
	}
	if origins := doc.Parameters["ControlUrl"].AllowedValues; len(origins) != 1 || origins[0] != origin {
		t.Fatal("activation permission detached from control service")
	}
	for region, d := range catalog {
		pins := doc.Mappings["RegionalBuilds"][region]
		for param, key := range map[string]string{"Artifacts": "bucket", "ImageDigest": "image", "LauncherDigest": "launcher", "PairingDigest": "pairing", "Repository": "repository", "RepositoryAccount": "repository_account", "ControlRole": "control_role"} {
			if _, input := doc.Parameters[param]; input || pins[param] != d[key] || !strings.Contains(string(first), "!FindInMap [RegionalBuilds, !Ref 'AWS::Region', "+param+"]") {
				t.Errorf("%s: expected an automatic regional value for %s", region, param)
			}
		}
	}
	delete(catalog["us-west-2"], "launcher")
	save()
	args := []string{"--cwd", root, "integration", "create", "office", "--generate", "pulumi", "--aws-catalog", "builds.json"}
	if err := run(t.Context(), args, io.Discard, io.Discard); err == nil {
		t.Fatal("accepted incomplete regional builds")
	}
	if _, err := os.Stat(filepath.Join(root, "tnl")); !os.IsNotExist(err) {
		t.Fatal("created files before checking all regions")
	}
}

func TestIntegrationOfflineGeneration(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "unused-state")
	t.Setenv("TNL_STATE_DIR", state)
	t.Setenv("TNL_SERVER", "https://control.example.test:8443")
	t.Setenv("TNL_ACCESS_TOKEN", "session-not-for-infrastructure")
	t.Setenv("AWS_PROFILE", "does-not-exist")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(root, "absent"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	for _, kind := range []string{"cloudformation", "pulumi", "terraform"} {
		t.Run(kind, func(t *testing.T) {
			cwd := t.TempDir()
			dir := "tnl"
			args := []string{"--cwd", cwd, "integration", "create", "aws-production", "--team", "shop", "--generate", kind, "--output", "json"}
			if kind == "terraform" {
				dir = filepath.Join("modules", "infra")
				args = append(args, "--output-dir", dir)
			}
			var out, diag bytes.Buffer
			generate := func() error {
				out.Reset()
				return run(t.Context(), args, &out, &diag)
			}
			if err := generate(); err != nil {
				t.Fatal(err, diag.String())
			}
			var report struct{ Files []string }
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Files) == 0 {
				t.Fatal(err, out.String())
			}
			stack := "stack.yaml"
			if kind == "cloudformation" {
				stack = "tnl-aws-production.yaml"
			}
			path := filepath.Join(cwd, dir, stack)
			data, err := os.ReadFile(path)
			if err != nil || strings.Contains(string(data), "session-not-for-infrastructure") || strings.Contains(string(data), "does-not-exist") {
				t.Fatal("bad offline stack", err)
			}
			var doc struct {
				Parameters map[string]struct {
					Default *string `yaml:"Default"`
				} `yaml:"Parameters"`
			}
			if err := yaml.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			for k, v := range map[string]string{"Integration": "aws-production", "Team": "shop", "Registration": "", "ControlUrl": "https://control.example.test:8443"} {
				if value := doc.Parameters[k].Default; value == nil || *value != v {
					t.Errorf("unexpected default for %s", k)
				}
			}
			if err := generate(); err != nil {
				t.Fatal("repeat generation", err)
			}
			if kind == "cloudformation" {
				return
			}
			wrapper := map[string]string{"pulumi": "integration.ts", "terraform": "main.tf"}[kind]
			file := filepath.Join(cwd, dir, wrapper)
			if len(report.Files) != 2 || !strings.HasSuffix(report.Files[1], wrapper) {
				t.Fatal("missing wrapper", report.Files)
			}
			if err := os.WriteFile(file, []byte("user edits"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := generate(); err == nil {
				t.Fatal("overwrote infrastructure")
			}
			if data, err := os.ReadFile(file); err != nil || string(data) != "user edits" {
				t.Fatal("lost user edits", err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("partial write on conflict", err)
			}
		})
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("generation opened client state", err)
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
			setup = "https://" + r.Host + "/setup/" + id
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
	out, diag, err := run("integration", "create", "shared", "--provider", "aws", "--aws-account", "123456789012", "--aws-region", "us-west-2", "--no-open")
	mu.Lock()
	if err != nil || diag != "" || setup == "" || !strings.Contains(out, setup) || !strings.Contains(out, "pending") || reads != 0 ||
		item.Spec.Compute != "ecs" || item.Spec.Region != "us-west-2" || item.Spec.AccountId != "123456789012" {
		t.Errorf("create must return the setup URL without polling: %q %q %v", out, diag, err)
	}
	mu.Unlock()
	out, diag, err = run("integration", "list")
	if err != nil || diag != "" || !strings.Contains(out, "NAME") || !strings.Contains(out, "shared") || !strings.Contains(out, "ecs") || strings.Contains(out, id) {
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
