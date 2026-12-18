package init

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInitSelectsStaticAppServiceWithoutEvaluatingTypeScript(t *testing.T) {
	for _, configuration := range []string{
		"version: 1\ntnl:\n  environments:\n    local:\n      services:\n        web:\n          http:\n            app: true\n        api:\n          http:\n            app: true\n        db:\n          postgres:\n            address: localhost:5432\n",
		`import { defineConfig } from "@madebyentropy/tnl/config";
export default defineConfig({environments:{local:{services:{web:{http:{app:true}},api:{http:{app:true}},db:{postgres:{address: "localhost:5432"}}}}}});`,
	} {
		root := copyInitFixture(t, "vite")
		name := "tnl.yml"
		if strings.HasPrefix(configuration, "import") {
			name = "tnl.config.ts"
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(configuration), 0o600); err != nil {
			t.Fatal(err)
		}
		plan, err := planInit(t.Context(), root)
		if err != nil || len(plan.NewFrameworkConfig) != 0 || !strings.Contains(strings.Join(plan.Actions, "\n"), "api, web") {
			t.Fatalf("ambiguous plan = %+v, %v", plan, err)
		}
		selected, err := NewPlanForService(t.Context(), root, "web", func(err error) string { return err.Error() })
		if err != nil || len(selected.Actions) != 0 || !bytes.Contains(selected.NewFrameworkConfig, []byte(`service: "web"`)) {
			t.Fatalf("selected plan = %+v, %v", selected, err)
		}
	}
}

func TestInitKeepsDynamicServiceSelectionExplicit(t *testing.T) {
	root := copyInitFixture(t, "vite")
	marker := filepath.Join(root, "must-not-run")
	source := `import { writeFileSync } from "node:fs"; writeFileSync(` + strconvQuote(marker) + `, "");
export default () => ({ environments: { local: { services: { web: {http: {app:true}} } } } });`
	if err := os.WriteFile(filepath.Join(root, "tnl.config.ts"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := planInit(t.Context(), root)
	if err != nil || plan.NewFrameworkConfig != nil || !strings.Contains(strings.Join(plan.Actions, "\n"), "--service NAME") {
		t.Fatalf("dynamic plan = %+v, %v", plan, err)
	}
	selected, err := NewPlanForService(t.Context(), root, "web", func(err error) string { return err.Error() })
	if err != nil || !bytes.Contains(selected.NewFrameworkConfig, []byte(`service: "web"`)) {
		t.Fatalf("selected dynamic plan = %+v, %v", selected, err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("planning evaluated project config", err)
	}
}

func TestInitGeneratedFrameworkConfigKeepsExplicitAppSelection(t *testing.T) {
	for _, framework := range []string{"vite", "next"} {
		t.Run(framework, func(t *testing.T) {
			root := copyInitFixture(t, framework)
			path := filepath.Join(root, framework+".config.ts")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			configuration := "version: 1\ntnl:\n  environments:\n    local:\n      services:\n        app:\n          http:\n            app: true\n        api:\n          http:\n            app: true\n"
			if err := os.WriteFile(filepath.Join(root, "tnl.yml"), []byte(configuration), 0o600); err != nil {
				t.Fatal(err)
			}
			plan, err := NewPlanForService(t.Context(), root, "app", func(err error) string { return err.Error() })
			if err != nil || len(plan.Actions) != 0 || !bytes.Contains(plan.NewFrameworkConfig, []byte(`service: "app"`)) {
				t.Fatalf("explicit app plan = %+v, %v", plan, err)
			}
			syntax, ok := parseConfigSyntax(plan.NewFrameworkConfig, path)
			if !ok || syntax.selectedService(framework) != "app" {
				t.Fatalf("generated framework config lost app selection: %s", plan.NewFrameworkConfig)
			}
			if err := os.WriteFile(path, plan.NewFrameworkConfig, 0o600); err != nil {
				t.Fatal(err)
			}
			again, err := NewPlanForService(t.Context(), root, "app", func(err error) string { return err.Error() })
			if err != nil || len(again.Actions) != 0 || again.NewFrameworkConfig != nil {
				t.Fatalf("repeat explicit app plan = %+v, %v", again, err)
			}
		})
	}
}

func strconvQuote(value string) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func TestInitWorkspaceDefersWithoutWritingOrInstalling(t *testing.T) {
	root := t.TempDir()
	for name, contents := range map[string]string{
		"package.json":          `{"workspaces":["apps/*"],"devDependencies":{"vite":"8"}}`,
		"apps/web/package.json": `{"scripts":{"dev":"vite"},"devDependencies":{"vite":"8"}}`,
		"apps/api/package.json": `{"scripts":{"dev":"tsx src/index.ts"},"dependencies":{"express":"5"}}`,
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := planInit(t.Context(), root)
	if err != nil || !plan.Deferred || !slices.Contains(plan.Actions, "tnl --cwd apps/web init") || !slices.Contains(plan.Actions, "tnl --cwd apps/api init") {
		t.Fatalf("workspace plan = %+v, %v", plan, err)
	}
	result, err := plan.Apply(t.Context(), Options{})
	if err != nil || result.Changed || len(result.Report.Files) != 0 {
		t.Fatalf("workspace result = %+v, %v", result, err)
	}
	if _, err := os.Stat(filepath.Join(root, "tnl.config.ts")); !os.IsNotExist(err) {
		t.Fatal("created a root service", err)
	}
}

func TestInitFrameworkDetectionUsesTheDevelopmentServer(t *testing.T) {
	for _, test := range []struct{ script, framework string }{
		{"next dev", "next"},
		{"vite --host", "vite"},
	} {
		detected, err := detectFramework(t.TempDir(), packageDocument{Scripts: map[string]string{"dev": test.script}, DevDependencies: map[string]string{"next": "16", "vite": "8"}})
		if err != nil || detected != test.framework {
			t.Fatalf("%s: %s, %v", test.script, detected, err)
		}
	}
}
