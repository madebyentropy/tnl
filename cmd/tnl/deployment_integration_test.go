package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	controlauthority "github.com/madebyentropy/tnl/internal/control/api/authority"
	controlpublic "github.com/madebyentropy/tnl/internal/control/api/public"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationCLIDeploymentCRUD(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	databaseURL := testutil.NewDisposablePostgresDatabaseURL(t, "deployment_cli")
	if err := controlstate.Migrate(t.Context(), databaseURL); err != nil {
		t.Fatal(err)
	}
	database, err := controlstate.Open(t.Context(), databaseURL, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", naming.ManagedURLModeSimple)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	now := time.Now().UTC()
	session, err := controltest.Session(t.Context(), database, "example.test", time.Hour, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	team := session.Identity.Memberships[0].TeamID
	approveWorkflowIntegration(t, database, team, session.Identity.Identity.ID, "aws-production")
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	public, err := controlpublic.NewHandler(controlpublic.Config{ControlURL: server.URL, ManagedURLMode: naming.ManagedURLModeSimple, OIDCIssuer: "https://identity.fixture.test"}, controlpublic.DatabaseStores(database), database, nil)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := controlauthority.NewHandler(controlauthority.Config{ControlURL: server.URL, ManagedDomain: "example.test"}, database)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := authority.Handler(r); pattern != "/" {
			authority.ServeHTTP(w, r)
		} else {
			public.ServeHTTP(w, r)
		}
	}))
	previous := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previous })
	root := filepath.Join(t.TempDir(), "state")
	local, err := clientstate.OpenWithOptions(t.Context(), root, clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
	if err != nil {
		t.Fatal(err)
	}
	if err = local.Close(); err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	for _, args := range [][]string{{"init", "--quiet", project}, {"-C", project, "remote", "add", "origin", "https://example.test/team/shop.git"}} {
		if output, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("initialize project: %v %s", err, output)
		}
	}
	file := filepath.Join(project, "tnl.json")
	remote := []string{"--server", server.URL, "--state-dir", root, "--access-token", session.AccessToken.String(), "--team", team}
	push := func(env, db string) controlv1.AppliedProjectConfiguration {
		t.Helper()
		source := fmt.Sprintf(`{"version":1,"tnl":{"environments":{
			"customer":{"via":"aws-production","services":{"db":{"postgres":%[1]s},"cache":{"tcp":"cache.internal:6379"}}},
			"sibling":{"via":"aws-production","services":{"db":{"postgres":"sibling.internal:5432"},"cluster":{"kubernetes":"https://cluster.internal"}}},
			"mixed":{"via":"aws-production","services":{"db":{"postgres":%[1]s},"web":{"http":"http://app.internal:3000","public":true}}}
		}}}`, db)
		if err := os.WriteFile(file, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		raw := cliCall(t, t.Context(), append([]string{"--config", file, "push", env, "--output=json"}, remote...))
		var saved controlv1.AppliedProjectConfiguration
		if err := json.Unmarshal(raw, &saved); err != nil || saved.AssignmentId == nil || saved.Via == nil || *saved.Via != "aws-production" {
			t.Fatal("save assigned environment", err)
		}
		return saved
	}
	const original = `{"rds_instance":"orders"}`
	const replacement = `"replacement.internal:5432"`
	applied := push("customer", original)
	call := func(operation ...string) ([]byte, error) {
		args := append([]string{"--no-config", "--no-telemetry", "environment"}, operation...)
		args = append(args, remote...)
		args = append(args, "--project-key", applied.ProjectKey, "--output", "json")
		var output, diagnostics bytes.Buffer
		err := run(t.Context(), args, &output, &diagnostics)
		return output.Bytes(), err
	}
	read := func(operation ...string) controlv1.Deployment {
		t.Helper()
		payload, err := call(operation...)
		if err != nil {
			t.Fatal(operation[0], err)
		}
		var deployment controlv1.Deployment
		if err = json.Unmarshal(payload, &deployment); err != nil {
			t.Fatal(err)
		}
		return deployment
	}
	created := read("show", "customer")
	repeated := push("customer", original)
	recovered := read("show", created.Id)
	selector := created.Targets["db"].Discovery
	if recovered.Id != created.Id || recovered.Revision != created.Revision || *repeated.AssignmentId != *applied.AssignmentId ||
		selector == nil || selector.Instance == nil || *selector.Instance != "orders" || selector.Region != "eu-west-1" || recovered.Via == nil || *recovered.Via != "aws-production" {
		t.Fatal("repeat push changed environment identity or lost RDS discovery")
	}
	push("customer", replacement)
	updated := read("show", created.Id)
	if updated.Revision != created.Revision+1 || updated.Services["db"].Id != created.Services["db"].Id || *updated.Targets["cache"].Address != "cache.internal:6379" {
		t.Fatal("CLI update changed service identity or an omitted target")
	}
	shown := read("show", "customer")
	if shown.Id != created.Id || *shown.Targets["db"].Address != "replacement.internal:5432" {
		t.Fatal("CLI name lookup lost the saved update")
	}
	sibling := push("sibling", replacement)
	cluster := sibling.Configuration.Services["cluster"]
	if cluster.Target != "cluster.internal:443" || cluster.TargetTls == nil || cluster.TargetTls.Hostname != "cluster.internal" || !cluster.TargetTls.HostnameFromTarget {
		t.Fatal("push lost the Kubernetes dial address or inferred HTTPS trust")
	}
	other := read("show", "sibling")
	listing, err := call("list", "--limit", "1")
	var page controlv1.DeploymentPage
	if err != nil || json.Unmarshal(listing, &page) != nil || len(page.Deployments) != 1 || page.NextCursor == nil {
		t.Fatal("CLI list did not preserve pagination", err)
	}
	listing, err = call("list", "--limit", "1", "--after", *page.NextCursor)
	first := page.Deployments[0].Id
	if err != nil || json.Unmarshal(listing, &page) != nil || len(page.Deployments) != 1 || page.Deployments[0].Id == first {
		t.Fatal("CLI pagination repeated a deployment", err)
	}
	cliCall(t, t.Context(), append([]string{"--no-config", "environment", "rename", "customer", "renamed", "--project-key", applied.ProjectKey}, remote...))
	if renamed := read("show", "renamed"); renamed.Id != created.Id || renamed.Services["db"].Id != created.Services["db"].Id || renamed.Via == nil || *renamed.Via != "aws-production" {
		t.Fatal("rename lost the assignment or service")
	}
	deleted, err := call("remove", "renamed")
	if err != nil || !bytes.Contains(deleted, []byte(`"deleted":true`)) {
		t.Fatal("CLI deletion did not report its finite result", err)
	}
	if _, err = call("show", created.Id); !errors.Is(err, clientcontrol.ErrNotFound) {
		t.Fatal("CLI deletion left the deployment readable", err)
	}
	if _, err = call("remove", created.Id); !errors.Is(err, clientcontrol.ErrNotFound) {
		t.Fatal("repeating removal recreated a deleted environment", err)
	}
	if read("show", other.Id).Id != other.Id {
		t.Fatal("CLI deletion affected its sibling")
	}
	mixed := push("mixed", `"database.internal:5432"`)
	if len(mixed.Services) != 2 || *mixed.AssignmentId == *applied.AssignmentId {
		t.Fatal("mixed environment reused a deleted assignment")
	}
	mixedDeployment := read("show", "mixed")
	if !strings.HasPrefix(mixedDeployment.Services["web"].Id, "svc_") || mixedDeployment.Services["web"].Endpoint == nil || !mixedDeployment.Services["web"].Endpoint.Public {
		t.Fatal("mixed deployment did not retain its public HTTP service binding")
	}
	push("mixed", replacement)
	updated = read("show", "mixed")
	if updated.Services["web"].Id != mixedDeployment.Services["web"].Id {
		t.Fatal("private target update changed a public URL binding")
	}
	if _, err := call("list"); err != nil {
		t.Fatal("mixed deployment blocked listing", err)
	}
	if _, err := call("remove", "mixed"); err != nil {
		t.Fatal("mixed deployment blocked deletion", err)
	}
	integrations, err := database.ListIntegrations(t.Context(), team, session.Identity.Identity.ID, "", time.Now())
	if err != nil || len(integrations.Integrations) != 1 {
		t.Fatal("list integration", err)
	}
	id := integrations.Integrations[0].ID
	if err := database.RemoveIntegration(t.Context(), team, session.Identity.Identity.ID, id, time.Now()); err == nil {
		t.Fatal("removed integration while the sibling still depended on it")
	}
	if _, err := call("remove", other.Id); err != nil {
		t.Fatal(err)
	}
	if err := database.RemoveIntegration(t.Context(), team, session.Identity.Identity.ID, id, time.Now()); err != nil {
		t.Fatal("environment removal did not revoke all three assignments", err)
	}
}
