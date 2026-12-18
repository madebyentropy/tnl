package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	projectinit "github.com/madebyentropy/tnl/internal/client/project/init"
	"github.com/madebyentropy/tnl/internal/failure"
)

func TestInitJavaScriptAppNeedsNoTypeScriptConfiguration(t *testing.T) {
	root := copyInitFixture(t, "vite")
	t.Chdir(root)
	var stdout, stderr bytes.Buffer
	if err := runInit(t.Context(), initCommand{NoInstall: true}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), "tsconfig") || strings.Contains(stdout.String(), "Finish setup:") || stderr.Len() != 0 {
		t.Fatalf("JavaScript setup = %q, stderr = %q", stdout.String(), stderr.String())
	}
	if _, err := os.Stat(filepath.Join(root, "tsconfig.json")); !os.IsNotExist(err) {
		t.Fatal("created a TypeScript config", err)
	}
}

func TestInitChecksNodeBeforeInstallingOrEditing(t *testing.T) {
	for _, old := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing", true: "old"}[old], func(t *testing.T) {
			root := copyInitFixture(t, "next")
			t.Chdir(root)
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			if old {
				putInitFile(t, bin, "node", "#!/bin/sh\nprintf 'v20.19.0\\n'\n", 0o700)
			}
			var stdout, stderr bytes.Buffer
			err := runInit(t.Context(), initCommand{}, &stdout, &stderr)
			var runtime *clientproject.TypeScriptRuntimeError
			if !errors.As(err, &runtime) || !strings.Contains(presentFailure(err).message, "22.18") {
				t.Fatalf("runtime diagnostic = %v", err)
			}
			if !old && !errors.Is(err, exec.ErrNotFound) {
				t.Fatalf("runtime cause was lost: %v", err)
			}
			if stdout.Len() != 0 || stderr.Len() != 0 {
				t.Fatalf("preflight output = %q, %q", stdout.String(), stderr.String())
			}
			if _, err := os.Stat(filepath.Join(root, "tnl.config.ts")); !os.IsNotExist(err) {
				t.Fatal("wrote config before checking Node", err)
			}
		})
	}
}

func TestInitInstallerFailureKeepsCauseAndSafeRetryCommand(t *testing.T) {
	root, bin := copyInitFixture(t, "next"), t.TempDir()
	t.Chdir(root)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	const secret = "registry-credential-do-not-render"
	putInitFile(t, bin, "pnpm", "#!/bin/sh\nprintf '"+secret+"\\n'\nprintf '"+secret+"\\n' >&2\nexit 27\n", 0o700)
	var stdout, stderr bytes.Buffer
	err := runInit(t.Context(), initCommand{}, &stdout, &stderr)
	var install *projectinit.InstallError
	var exit *exec.ExitError
	if !errors.As(err, &install) || !errors.As(err, &exit) || exit.ExitCode() != 27 {
		t.Fatalf("installer cause = %v", err)
	}
	presentation := presentFailure(err)
	if presentation.reason != failure.InitFailed || !strings.Contains(presentation.action, "pnpm add --save-dev @madebyentropy/tnl") ||
		strings.Contains(presentation.action, "--reporter") || strings.Contains(stdout.String()+stderr.String()+presentation.message+presentation.action, secret) {
		t.Fatalf("installer output = %q, %q; presentation %+v", stdout.String(), stderr.String(), presentation)
	}
	if _, err := os.Stat(filepath.Join(root, "tnl.config.ts")); !os.IsNotExist(err) {
		t.Fatal("created config after failed installation", err)
	}
}

func TestInitReportsCompletedEditsWhenGenerationFails(t *testing.T) {
	for _, output := range []statusOutputMode{statusOutputHuman, statusOutputJSON} {
		t.Run(string(output), func(t *testing.T) {
			root := copyInitFixture(t, "vite")
			t.Chdir(root)
			putInitFile(t, root, "tnl.config.ts", `throw new Error("configuration-secret-do-not-render")`, 0o600)
			var stdout, stderr bytes.Buffer
			err := runInit(t.Context(), initCommand{NoInstall: true, Service: "app", Output: output}, &stdout, &stderr)
			if err == nil || strings.Contains(stdout.String()+stderr.String()+presentFailure(err).message, "configuration-secret") {
				t.Fatalf("generation failure = %v, stdout %q, stderr %q", err, stdout.String(), stderr.String())
			}
			if output == statusOutputHuman {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), "Setup stopped after these changes:") || !strings.Contains(stderr.String(), "Updated vite.config.ts") {
					t.Fatalf("missing partial result: %q, %q", stdout.String(), stderr.String())
				}
			} else {
				var receipt initReceipt
				if json.Unmarshal(stdout.Bytes(), &receipt) != nil || receipt.file("vite.config.ts") != "updated" {
					t.Fatalf("missing partial JSON receipt: %q", stdout.String())
				}
				if status, _ := receipt.step("generate"); status != "failed" {
					t.Fatalf("generation status = %q", status)
				}
			}
		})
	}
}

func TestInitReusesWorkspaceProjectAndWiresTypesFromTheApp(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	git := exec.Command("git", "init", "--quiet", root)
	if output, err := git.CombinedOutput(); err != nil {
		t.Fatalf("initialize fixture Git: %s, %v", output, err)
	}
	app := filepath.Join(root, "apps", "web")
	if err := os.MkdirAll(app, 0o700); err != nil {
		t.Fatal(err)
	}
	putInitFile(t, root, "tnl.yml", "version: 1\ntnl:\n  environments:\n    local:\n      services: {web: {http: {app: true}, public: true}}\n", 0o600)
	putInitFile(t, app, "package.json", `{"packageManager":"npm@11","scripts":{"dev":"vite"},"devDependencies":{"vite":"8","@madebyentropy/tnl":"*"}}`, 0o600)
	putInitFile(t, app, "vite.config.ts", "export default { plugins: [] };\n", 0o600)
	putInitFile(t, app, "tsconfig.json", `{"include":["src"]}`, 0o600)
	t.Chdir(app)
	for range 2 {
		receipt := runInitJSON(t, "--no-install")
		if receipt.file("../../tnl.yml") != "unchanged" || receipt.file("../../.tnl/generated/project.d.ts") == "" || receipt.file("tnl.config.ts") != "" {
			t.Fatalf("shared project receipt = %+v", receipt)
		}
	}
	data, err := os.ReadFile(filepath.Join(app, "tsconfig.json"))
	if err != nil || !bytes.Contains(data, []byte("../../.tnl/generated/project.d.ts")) || !bytes.Contains(data, []byte(`"src"`)) {
		t.Fatalf("app types = %s, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(app, "tnl.config.ts")); !os.IsNotExist(err) {
		t.Fatal("shadowed workspace config", err)
	}
}

func TestInitGeneratesHyphenatedServiceAndReportsArtifactRepair(t *testing.T) {
	root := copyInitFixture(t, "vite")
	t.Chdir(root)
	var stdout bytes.Buffer
	if err := runInit(t.Context(), initCommand{Service: "web-app"}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	putInitFile(t, filepath.Join(root, ".tnl", "generated"), "services.ts", "// stale\n", 0o600)
	stdout.Reset()
	if err := runInit(t.Context(), initCommand{Service: "web-app"}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), "already configured") || !strings.Contains(stdout.String(), "Generated .tnl/generated/") {
		t.Fatalf("artifact repair = %q", stdout.String())
	}
}

func TestInitKeepsTheAppDirectoryInItsDevelopmentCommand(t *testing.T) {
	root := copyInitFixture(t, "vite")
	t.Chdir(t.TempDir())
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), []string{"--no-telemetry", "--cwd", root, "init", "--no-install"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), guidanceCommand([]string{"npm", "--prefix", canonical, "run", "dev"})) ||
		!strings.Contains(stdout.String(), guidanceCommand([]string{"npx", "--prefix", canonical, "tnl", "--cwd", canonical, "auth", "login"})) ||
		!strings.Contains(stdout.String(), guidanceCommand([]string{"npx", "--prefix", canonical, "tnl", "--cwd", canonical, "wait", "app"})) ||
		strings.Index(stdout.String(), "auth login") > strings.Index(stdout.String(), "Start your app:") {
		t.Fatalf("scoped startup instructions = %q", stdout.String())
	}
}

func TestInitUsesTheProjectRunnerForAuthAndWait(t *testing.T) {
	for _, test := range []struct {
		manager string
		runner  string
	}{
		{"npm", "npx"},
		{"pnpm", "pnpm exec"},
		{"yarn", "yarn exec --"},
		{"bun", "bunx"},
	} {
		t.Run(test.manager, func(t *testing.T) {
			root := copyInitFixture(t, "vite")
			if err := os.Remove(filepath.Join(root, "package-lock.json")); err != nil {
				t.Fatal(err)
			}
			putInitFile(t, root, "package.json", fmt.Sprintf(`{"packageManager":%q,"scripts":{"dev":"vite"},"devDependencies":{"vite":"8","@madebyentropy/tnl":"*"}}`, test.manager+"@1"), 0o600)
			t.Chdir(root)
			var stdout, stderr bytes.Buffer
			if err := runInit(t.Context(), initCommand{NoInstall: true}, &stdout, &stderr); err != nil {
				t.Fatal(err)
			}
			for _, args := range []string{"auth login", "wait app"} {
				command := "\n" + test.runner + " tnl " + args + "\n"
				if !strings.Contains(stdout.String(), command) || strings.Contains(stdout.String(), "\ntnl "+args+"\n") {
					t.Fatalf("missing project runner %q: %q", command, stdout.String())
				}
			}
			if stderr.Len() != 0 {
				t.Fatalf("stderr = %q", stderr.String())
			}
		})
	}
}

func TestInitScopesTheProjectRunnerToTheApp(t *testing.T) {
	root := filepath.Join(t.TempDir(), "app's checkout")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	ctx := withCheckout(t.Context(), root)
	for _, test := range []struct {
		manager string
		runner  []string
	}{
		{"npm", []string{"npx", "--prefix", root}},
		{"pnpm", []string{"pnpm", "--dir", root, "exec"}},
		{"yarn", []string{"yarn", "--cwd", root, "exec", "--"}},
		{"bun", []string{"bunx", "--cwd", root}},
		{"", nil},
	} {
		t.Run(test.manager, func(t *testing.T) {
			plan := projectinit.Plan{Root: root, PackageManager: test.manager}
			for _, args := range [][]string{{"auth", "login"}, {"wait"}} {
				want := guidanceCommand(append(append(test.runner, "tnl", "--cwd", root), args...))
				if got := initTnlCommand(ctx, plan, args...); got != want {
					t.Fatalf("scoped command = %q, want %q", got, want)
				}
			}
		})
	}
}

func TestInitWaitsForTheSelectedAppService(t *testing.T) {
	for _, test := range []struct {
		name, services, selected string
		configured               bool
	}{
		{"explicit", "web: {http: {app: true}}, api: {http: {app: true}}", "web", false},
		{"inferred", "web: {http: {app: true}}", "", false},
		{"existing integration", "web: {http: {app: true}}, api: {http: {app: true}}", "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := copyInitFixture(t, "vite")
			configuration := fmt.Sprintf("version: 1\ntnl:\n  environments:\n    local:\n      services: {%s}\n", test.services)
			putInitFile(t, root, "tnl.yml", configuration, 0o600)
			if test.configured {
				putInitFile(t, root, "vite.config.ts", `import tnl from "@madebyentropy/tnl/vite"; export default { plugins: [tnl({ service: "web" })] };`, 0o600)
			}
			t.Chdir(root)
			var stdout, stderr bytes.Buffer
			if err := runInit(t.Context(), initCommand{NoInstall: true, Service: test.selected}, &stdout, &stderr); err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(stdout.String(), "\nnpx tnl wait web\n") || strings.Contains(stdout.String(), "Finish setup:") || stderr.Len() != 0 {
				t.Fatalf("selected readiness command = %q, stderr = %q", stdout.String(), stderr.String())
			}
		})
	}
}
