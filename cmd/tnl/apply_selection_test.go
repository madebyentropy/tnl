package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestDeploymentCommandsLoadOnlyTheSelectedProjectBindings(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "tnl.json")
	// local Compose discovery would fail because there is no Compose file here.
	source := `{"version":1,"tnl":{"environments":{"local":{"services":{"db":{"postgres":{"compose":"db","port":5432}},"web":{"http":{"app":true}}}},"production":{"via":"office","services":{"db":{"postgres":{"address":"production.internal:5432"}}}}}}}`
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--config", path, "push", "production"},
		{"--config", path, "diff", "production"},
		{"--config", path, "connect", "db", "--env", "production"},
		{"--config", path, "status", "--env", "production"},
	} {
		var flags cli
		parser := commandForTest(&flags, io.Discard)
		if _, err := parser(args); err != nil {
			t.Fatal(err)
		}
		project, err := loadProjectConfigurationWithSalt(t.Context(), flags, [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		if project.Deployment != "production" || len(project.Config.Services) != 1 || string(*project.Config.Services["db"].Target.Address) != "production.internal:5432" || len(project.Declared.Environments) != 2 {
			t.Fatal("command discovered or loaded a sibling deployment", args, project)
		}
	}
}

func TestEnvironmentChangesRequireAnExplicitName(t *testing.T) {
	for _, args := range [][]string{{"diff"}, {"push"}, {"apply"}, {"push", "--deployment", "production"}, {"push", "production", "--dry-run"}, {"push", "production", "--diff"}} {
		if _, err := commandForTest(&cli{}, io.Discard)(args); err == nil {
			t.Fatal("accepted ambiguous environment change", args)
		}
	}
}
