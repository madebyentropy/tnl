package connector_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/pkg/tnl"
)

func installSDKNativePackage(t *testing.T, root, binary string) {
	t.Helper()
	manifest, err := os.ReadFile("../../../packages/ts/package.json")
	if err != nil {
		t.Fatal(err)
	}
	var sdk struct{ Version string }
	if err := json.Unmarshal(manifest, &sdk); err != nil {
		t.Fatal(err)
	}
	arch := runtime.GOARCH
	if arch == "amd64" {
		arch = "x64"
	}
	packageName := fmt.Sprintf("tnl-%s-%s", runtime.GOOS, arch)
	packageDir := filepath.Join(root, "node_modules", "@madebyentropy", packageName)
	if err := os.MkdirAll(filepath.Join(packageDir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packageDir, "package.json"), []byte(fmt.Sprintf(`{"name":"@madebyentropy/%s","version":%q}`, packageName, sdk.Version)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(binary, filepath.Join(packageDir, "bin", "tnl")); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresLocalDeployment(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	if *connectionCLIBinary == "" {
		t.Fatal("the connections Task must supply -tnl-cli-binary")
	}
	database, err := url.Parse(testutil.NewDisposablePostgresDatabaseURL(t, "local_sdk"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	installSDKNativePackage(t, root, *connectionCLIBinary)
	sdk, err := filepath.Abs("../../../packages/ts")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sdk, filepath.Join(root, "node_modules", "@madebyentropy", "tnl")); err != nil {
		t.Fatal(err)
	}
	configuration, err := json.Marshal(map[string]any{"version": 1, "tnl": map[string]any{
		"environments": map[string]any{
			"local":      map[string]any{"services": map[string]any{"db": map[string]any{"postgres": database.Host}}},
			"production": map[string]any{"via": "office", "services": map[string]any{"reports": map[string]any{"postgres": "reports.internal:5432"}}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tnl.json"), configuration, 0600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "absent-client-state")
	var environment []string
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "TNL_") && !strings.HasPrefix(value, "OTEL_") {
			environment = append(environment, value)
		}
	}
	environment = append(environment, "TNL_STATE_DIR="+state, "TNL_SERVER=https://unreachable.invalid", "NODE_PATH="+filepath.Join(root, "node_modules"))
	generate := exec.CommandContext(t.Context(), *connectionCLIBinary, "generate")
	generate.Dir, generate.Env = root, environment
	if output, err := generate.CombinedOutput(); err != nil {
		t.Fatalf("generate offline service facts: %v\n%s", err, output)
	}
	native := exec.CommandContext(t.Context(), *connectionCLIBinary, "runtime", "connections", "local", "--directory", root, "--service", "db", "--protocol", "postgres")
	native.Dir, native.Env = root, environment
	if output, err := native.CombinedOutput(); err != nil {
		t.Fatalf("resolve local database settings: %v\n%s", err, output)
	}
	fixture, err := filepath.Abs("../../../packages/ts/test/fixtures/local-deployment.ts")
	if err != nil {
		t.Fatal(err)
	}
	password, _ := database.User.Password()
	input, err := json.Marshal(map[string]string{"directory": root, "user": database.User.Username(), "password": password, "database": strings.TrimPrefix(database.Path, "/")})
	if err != nil {
		t.Fatal(err)
	}
	for _, runtime := range []string{"node", "bun", "python"} {
		t.Run(runtime, func(t *testing.T) {
			command := exec.CommandContext(t.Context(), runtime, fixture)
			command.Env = environment
			if runtime == "python" {
				python, err := filepath.Abs("../../../packages/py")
				if err != nil {
					t.Fatal(err)
				}
				command = exec.CommandContext(t.Context(), filepath.Join(python, ".venv/bin/python"), filepath.Join(python, "tests/local_environment.py"), *connectionCLIBinary)
				command.Env = append(environment, "PYTHONPATH="+filepath.Join(root, ".tnl/generated/python")+string(os.PathListSeparator)+filepath.Join(python, "src"))
			}
			command.Dir, command.Stdin = root, bytes.NewReader(input)
			if output, err := command.CombinedOutput(); err != nil || string(output) != "local PostgreSQL query passed\n" {
				t.Fatalf("local environment SDK: %v\n%s", err, output)
			}
		})
	}
	t.Run("go", func(t *testing.T) {
		t.Setenv("TNL_CONFIG", "")
		t.Setenv("TNL_STATE_DIR", state)
		t.Setenv("TNL_SERVER", "https://unreachable.invalid")
		ctx := t.Context()
		local, err := tnl.OpenEnvironment(ctx, "local", tnl.EnvironmentOptions{
			Directory: root, Services: map[string]string{"db": "postgres"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := local.Close(); err != nil {
				t.Error(err)
			}
		}()
		settings, err := local.Connect(ctx, "db")
		if err != nil || settings.TLS != nil || settings.Protocol != "postgres" {
			t.Fatal("unexpected local database settings", err)
		}
		config, err := pgx.ParseConfig(database.String())
		if err != nil {
			t.Fatal(err)
		}
		config.Host, config.Port, config.TLSConfig, config.Fallbacks = settings.Host, uint16(settings.Port), settings.TLS, nil
		db, err := pgx.ConnectConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close(ctx)
		var answer int
		if err := db.QueryRow(ctx, "select 42::int").Scan(&answer); err != nil || answer != 42 {
			t.Fatal("local pgx query", err)
		}
	})
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("local SDK opened client state", err)
	}
}
