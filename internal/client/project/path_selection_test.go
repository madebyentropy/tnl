package project

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
)

func TestResolvePathSelectionPrecedence(t *testing.T) {
	for _, test := range []struct {
		name                         string
		option, environment, project pathselection.Mode
		want                         pathselection.Mode
	}{
		{name: "default", want: pathselection.Auto},
		{name: "project", project: pathselection.PreferDirect, want: pathselection.PreferDirect},
		{name: "environment", environment: pathselection.Auto, project: pathselection.PreferDirect, want: pathselection.Auto},
		{name: "option", option: pathselection.Auto, environment: pathselection.PreferDirect, project: pathselection.PreferDirect, want: pathselection.Auto},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("TNL_PATH_SELECTION", string(test.environment))
			var configuration config.TNL
			if test.project != "" {
				configuration.PathSelection = &test.project
			}
			got, err := ResolvePathSelection(test.option, configuration)
			if err != nil || got != test.want {
				t.Fatalf("resolved %q, want %q: %v", got, test.want, err)
			}
		})
	}
}

func TestResolvePathSelectionRejectsInvalidSelectedValue(t *testing.T) {
	for _, values := range [][3]pathselection.Mode{
		{"direct-first", "", ""},
		{"", "invalid", ""},
		{"", "", "invalid"},
	} {
		t.Run(string(values[0])+string(values[1])+string(values[2]), func(t *testing.T) {
			t.Setenv("TNL_PATH_SELECTION", string(values[1]))
			if _, err := ResolvePathSelection(values[0], config.TNL{PathSelection: &values[2]}); err == nil {
				t.Fatal("invalid selected preference was accepted")
			}
		})
	}
}

func TestProjectPathSelectionConfiguration(t *testing.T) {
	for _, file := range []struct{ name, source string }{
		{"tnl.json", `{"version":1,"tnl":{"path_selection":"prefer-direct"}}`},
		{"tnl.yml", "version: 1\ntnl:\n  path_selection: prefer-direct\n"},
		{"tnl.config.ts", `export default {pathSelection: "prefer-direct"};`},
	} {
		t.Run(file.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, file.name)
			if err := os.WriteFile(path, []byte(file.source), 0600); err != nil {
				t.Fatal(err)
			}
			project, err := Resolve(t.Context(), Selection{Path: path}, root, [32]byte{})
			if err != nil {
				t.Fatal(err)
			}
			if project.Config.PathSelection == nil || *project.Config.PathSelection != pathselection.PreferDirect {
				t.Fatal("project configuration lost its path preference")
			}
		})
	}
}
