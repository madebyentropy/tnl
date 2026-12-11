package main

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func buildRepository(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "fixture")
	t.Setenv("GIT_AUTHOR_EMAIL", "fixture@example.test")
	t.Setenv("GIT_COMMITTER_NAME", "fixture")
	t.Setenv("GIT_COMMITTER_EMAIL", "fixture@example.test")
	for path, value := range map[string]string{
		"go.mod": "module fixture\n\ngo 1.27.5\n",
		"fixture_test.go": `package fixture
import ("flag"; "testing")
var probe = flag.String("tnl-probe", "", "")
func TestA(t *testing.T) { if *probe != "kept" { t.Fatal("lost execution inputs") } }
func TestB(t *testing.T) { if *probe != "kept" { t.Fatal("lost execution inputs") } }
`,
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		command := exec.CommandContext(t.Context(), "git", args...)
		command.Dir = root
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	git("init", "--quiet")
	git("add", ".")
	sha := git("commit-tree", git("write-tree"), "-m", "fixture")
	git("update-ref", "HEAD", sha)
	return root
}

func TestReusedBuildRunsEachConsumerWithoutCompilingAndSurvivesCleanup(t *testing.T) {
	root, directory := buildRepository(t), filepath.Join(t.TempDir(), "build")
	if err := prepareTestBuild(t.Context(), root, directory, []string{"go", "test", "."}); err != nil {
		t.Fatal(err)
	}
	// retaining git permits source verification, but no Go compiler is available.
	path := t.TempDir()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(git, filepath.Join(path, "git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", path)
	for _, shard := range []string{"1/2", "2/2"} {
		prepared, err := reuseTestBuild(t.Context(), root, directory, []string{
			"go", "test", ".", "-run=^Test", "-count=2", "-args", "-tnl-probe=kept",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := prepared.selectShard(t.Context(), shard); err != nil {
			t.Fatal(err)
		}
		if err := prepared.run(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		if err := prepared.close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(directory, "package-0.test")); err != nil {
			t.Fatal("consumer cleanup removed the shared build", err)
		}
	}
}

func TestBuildReuseRejectsMismatchesInsteadOfCompiling(t *testing.T) {
	root, directory := buildRepository(t), filepath.Join(t.TempDir(), "build")
	if err := prepareTestBuild(t.Context(), root, directory, []string{"go", "test", "."}); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(filepath.Join(directory, "build.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(directory, "build.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*testBuild){
		"schema":            func(m *testBuild) { m.Schema++ },
		"revision":          func(m *testBuild) { m.Revision = strings.Repeat("f", 40) },
		"root":              func(m *testBuild) { m.Root += "-other" },
		"toolchain":         func(m *testBuild) { m.Go += "-other" },
		"os":                func(m *testBuild) { m.OS = "other" },
		"arch":              func(m *testBuild) { m.Arch = "other" },
		"instrumentation":   func(m *testBuild) { m.Flags = []string{"-race"} },
		"environment":       func(m *testBuild) { m.Environment["GOFLAGS"] = "-tags=other" },
		"missing package":   func(m *testBuild) { m.Tests = nil },
		"duplicate package": func(m *testBuild) { m.Tests = append(m.Tests, m.Tests[0]) },
		"checksum":          func(m *testBuild) { m.Tests[0].File.SHA256 = strings.Repeat("0", 64) },
		"path traversal":    func(m *testBuild) { m.Tests[0].File.Path = "../outside" },
	} {
		t.Run(name, func(t *testing.T) {
			var manifest testBuild
			if err := json.Unmarshal(original, &manifest); err != nil {
				t.Fatal(err)
			}
			mutate(&manifest)
			data, _ := json.Marshal(manifest)
			if err := os.WriteFile(filepath.Join(directory, "build.json"), data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := reuseTestBuild(t.Context(), root, directory, []string{"go", "test", "."}); err == nil {
				t.Fatal("accepted incompatible build")
			}
		})
	}
}

func TestBuildReuseRequiresCleanSourcesAndKeepsEarlierBuilds(t *testing.T) {
	root, directory := buildRepository(t), filepath.Join(t.TempDir(), "build")
	if err := prepareTestBuild(t.Context(), root, directory, []string{"go", "test", "."}); err != nil {
		t.Fatal(err)
	}
	if err := prepareTestBuild(t.Context(), root, directory, []string{"go", "test", "."}); err == nil {
		t.Fatal("overwrote an earlier build")
	}
	if err := os.WriteFile(filepath.Join(root, "new.go"), []byte("package fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reuseTestBuild(t.Context(), root, directory, []string{"go", "test", "."}); err == nil {
		t.Fatal("accepted dirty sources")
	}
}

func TestIncompleteBuildIsRemovedAndCanceledBuildDoesNotStart(t *testing.T) {
	root, directory := buildRepository(t), filepath.Join(t.TempDir(), "build")
	if err := prepareTestBuild(t.Context(), root, directory, []string{"go", "test", "./missing"}); err == nil {
		t.Fatal("built missing package")
	}
	if _, err := os.Stat(directory); !os.IsNotExist(err) {
		t.Fatal("retained partial build", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := prepareTestBuild(ctx, root, directory, []string{"go", "test", "."}); err == nil {
		t.Fatal("started canceled build")
	}
}

func TestSharedCLIUsesTheOriginalConsumerInstrumentation(t *testing.T) {
	for _, consumer := range []string{"cmd/tnl", "tests/integration/connector", "internal/daemon"} {
		t.Run(consumer, func(t *testing.T) {
			root := buildRepository(t)
			directory := filepath.Join(t.TempDir(), "build")
			tools := t.TempDir()
			log := filepath.Join(tools, "calls")
			program := `#!/bin/sh
printf '%s\n' "$*" >> "$COMMANDS"
while [ "$1" != -o ]; do shift; done
printf '#!/bin/sh\nexit 0\n' > "$2"
`
			if err := os.WriteFile(filepath.Join(tools, "go"), []byte(program), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("COMMANDS", log)
			command := []string{"go", "test", "-race", "./" + consumer}
			if err := prepareTestBuild(t.Context(), root, directory, command); err != nil {
				t.Fatal(err)
			}
			prepared, err := reuseTestBuild(t.Context(), root, directory, command)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) < 2 || !strings.Contains(lines[0], " -race ") {
				t.Fatal("test binary lost race instrumentation", string(data))
			}
			wantRace := consumer == "tests/integration/connector"
			if strings.Contains(lines[1], " -race ") != wantRace {
				t.Fatal("native command instrumentation changed", string(data))
			}
			flag := "-tnl-cli-binary="
			if consumer == "internal/daemon" {
				flag = "-tnl-prebuilt-binary-directory="
				if len(lines) != 4 {
					t.Fatal("daemon build must supply the CLI, daemon, and Compose target", string(data))
				}
			}
			if !strings.Contains(strings.Join(prepared.arguments, " "), flag+directory) {
				t.Fatal("prepared native commands were not handed to the test", prepared.arguments)
			}
		})
	}
}

func TestSharedBuildRejectsSymlinkExecutables(t *testing.T) {
	directory := t.TempDir()
	source := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(source, []byte("outside"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, filepath.Join(directory, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := checkedBuildFile(directory, buildFile{Path: "linked", SHA256: strings.Repeat("0", 64)}); err == nil {
		t.Fatal("followed an artifact symlink")
	}
}

func TestDaemonBuildPlanCoversEveryNativeFixtureConsumer(t *testing.T) {
	paths, err := filepath.Glob("../../internal/daemon/*_test.go")
	if err != nil || len(paths) == 0 {
		t.Fatal("daemon fixture sources", err)
	}
	used := map[string]bool{}
	for _, path := range paths {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name, ok := call.Fun.(*ast.Ident)
			if !ok || name.Name != "buildIntegrationBinary" {
				return true
			}
			if len(call.Args) != 4 {
				t.Fatal("native fixture build signature changed", path)
			}
			literal, ok := call.Args[3].(*ast.BasicLit)
			if !ok {
				t.Fatal("native fixture package is not explicit", path)
			}
			source, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			used[source] = true
			return true
		})
	}
	plan := testCommand{packages: []string{"./internal/daemon"}, buildFlags: []string{"-race"}}
	var planned, actual []string
	for _, command := range commandBuilds(plan, true) {
		planned = append(planned, command.source)
	}
	for source := range used {
		actual = append(actual, source)
	}
	slices.Sort(planned)
	slices.Sort(actual)
	if !slices.Equal(planned, actual) {
		t.Fatalf("prepared commands %v do not cover native fixture consumers %v", planned, actual)
	}
}
