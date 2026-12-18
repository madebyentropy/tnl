package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/client/background"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/failure"
)

func TestMain(m *testing.M) {
	// --bg re-execs os.Executable(), which here is the test binary. answer
	// the dispatch test's bootstrap instead of starting the test suite again.
	if slices.Equal(os.Args[1:], []string{"runtime", "job"}) {
		err := background.RunChild(context.Background(), func(_ context.Context, spec background.Bootstrap) error {
			if spec.Kind != background.KindPublish {
				return errors.New("unexpected background job")
			}
			return failure.Wrap("publish fixture", failure.PublisherSelectionInvalid, errors.New("rejected by child"))
		})
		if reason, ok := failure.ReasonOf(err); !ok || reason != failure.PublisherSelectionInvalid {
			os.Exit(1)
		}
		os.Exit(0)
	}
	// routine tests must not read or create credentials in the user's Keychain.
	clientstate.UseMemoryKeychainForTesting()
	// CLI tests opt into each setting explicitly.
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		// the subprocess fixtures validate their inherited handshake and sockets.
		if name == "TNL_INTERNAL_JOB_BOOTSTRAP" {
			continue
		}
		if strings.HasPrefix(name, "TNL_") || strings.HasPrefix(name, "TNLD_") {
			if err := os.Unsetenv(name); err != nil {
				panic(err)
			}
		}
	}
	// ordinary CLI fixtures must not send anonymous reports to production.
	if err := os.Setenv("TNL_NO_TELEMETRY", "1"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}
