package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
)

func TestIntegrationCLIAddEnvironmentService(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	f := newCLIWorkflow(t)
	ctx, root := t.Context(), t.TempDir()
	person := f.state(t, "person")
	f.loginPerson(t, person)
	session, err := openTeamSession(ctx, remoteFlags{ServerURL: f.url, StateDir: person}, "add workflow", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	team := session.Identity().PersonalTeamId
	approveWorkflowIntegration(t, f.database, team, session.Identity().Identity.Id, "cloud")
	for _, args := range [][]string{{"init", "--quiet", root}, {"-C", root, "remote", "add", "origin", "https://example.test/cli/add.git"}} {
		if err := exec.CommandContext(ctx, "git", args...).Run(); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(git, filepath.Join(bin, "git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	var out, prompts bytes.Buffer
	flags := cli{Cwd: root}
	flags.Add.StateDir, flags.Add.ServerURL = person, f.url
	a := commandApp{flags: &flags, out: &out, errOut: &prompts}
	if err := a.addService(ctx, strings.NewReader("2\nproduction\n1\n2\n2\norders-prod\n1\n2\n2\norders\n2\n")); err != nil {
		t.Fatal(err, prompts.String())
	}
	path := filepath.Join(root, "tnl.yml")
	doc, err := config.LoadDocument(path)
	if err != nil {
		t.Fatal(err)
	}
	production := doc.TNL.Environments["production"]
	db := production.Services["orders"]
	if *production.Via != "cloud" || *db.Postgres.RDSCluster != "orders-prod" || *db.Postgres.Endpoint != "reader" ||
		db.Postgres.Region != nil || !db.Postgres.TLS.AllowClassical || *db.Access != "team" || !strings.Contains(out.String(), "tnl diff production") {
		t.Fatal("missing integration, target or follow-up", out.String())
	}
	saved := pushWorkflowEnvironment(t, path, person, "production")
	if saved.Region == nil || *saved.Region != "eu-west-1" || saved.AssignmentId == nil {
		t.Fatal("added service did not inherit integration placement")
	}
	out.Reset()
	prompts.Reset()
	flags.Add.Environment = "production"
	if err := a.addService(ctx, strings.NewReader("3\n2\ncluster-a\n1\ncluster\n1\n")); err != nil {
		t.Fatal(err, prompts.String())
	}
	if strings.Contains(prompts.String(), "Which integration") {
		t.Fatal("existing environment asked for another integration")
	}
	if saved := pushWorkflowEnvironment(t, path, person, "production"); len(saved.Services) != 2 {
		t.Fatal("added EKS binding replaced the database")
	}
	flags.Add.Environment = "staging"
	prompts.Reset()
	if err := a.addService(ctx, strings.NewReader("2\nhost\noffice\n1\nhttp://127.0.0.1:3000\n1\nweb\n2\n")); err != nil {
		t.Fatal(err, prompts.String())
	}
	doc, err = config.LoadDocument(path)
	if err != nil || *doc.TNL.Environments["staging"].Via != "office" || !strings.Contains(prompts.String(), "/setup/int_") {
		t.Fatal("did not save a new pending integration", err)
	}
	flags.Add.Environment = "preview"
	prompts.Reset()
	if err := a.addService(withCheckout(ctx, root), strings.NewReader("3\naws\n4\nfuture\n3\ncluster-b\n1\ncluster\n1\n")); err != nil {
		t.Fatal(err, prompts.String())
	}
	doc, err = config.LoadDocument(path)
	if err != nil || *doc.TNL.Environments["preview"].Via != "future" || strings.Contains(prompts.String(), "AWS profile") {
		t.Fatal("did not save the infrastructure-first selection", err)
	}
	if _, err := os.Stat(filepath.Join(root, "tnl", "main.tf")); err != nil {
		t.Fatal(err)
	}
	inventory, err := session.Authenticated().Control.IntegrationInventory(ctx, team)
	if err != nil || len(inventory) != 2 {
		t.Fatal("generation reserved an integration before deployment", err)
	}
}
