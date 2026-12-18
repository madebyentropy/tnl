package daemon

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/publisher/identity/publishingtest"
	"github.com/madebyentropy/tnl/internal/testutil"
)

func TestIntegrationNativePublisherFactory(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	repo, directory := integrationRepositoryRoot(t), t.TempDir()
	binary := filepath.Join(directory, "tnl")
	buildIntegrationBinary(t, repo, binary, "./cmd/tnl")
	installPublicationSDKs(t, repo, directory, binary)
	for _, sdk := range []string{"node", "bun", "python"} {
		t.Run(sdk, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
			defer cancel()
			origin := publishingtest.AppControl(t)
			host := deployment.Host{Name: "office", StateDir: filepath.Join(directory, "state-"+sdk)}
			if _, err := host.Pair(ctx, origin, "acme", ""); err != nil {
				t.Fatal(err)
			}
			var command *exec.Cmd
			if sdk == "python" {
				command = exec.CommandContext(ctx, "uv", "run", "--frozen", "--project", filepath.Join(repo, "packages/py"), "python", filepath.Join(directory, "paired-publisher.py"), origin)
			} else {
				command = exec.CommandContext(ctx, sdk, filepath.Join(directory, "paired-publisher.ts"), origin, sdk)
			}
			command.Dir = directory
			command.Env = append(os.Environ(), "TNL_STATE_DIR="+host.StateDir, "TNL_NO_TELEMETRY=1", "PYTHONPATH="+filepath.Join(directory, "python"))
			stop := isolateIntegrationCommand(t, command)
			defer stop()
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("%s SDK did not open, fence, close, and reopen its publisher: %v\n%s", sdk, err, output)
			}
			if err := host.Unpair(ctx); err != nil {
				t.Fatal("SDK left a publisher running", err)
			}
		})
	}
}
