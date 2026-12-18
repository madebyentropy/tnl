package installed

import (
	"testing"
)

func TestTelemetryInstallationPreservesInstallerChoiceForEveryJobKind(t *testing.T) {
	for _, kind := range []Kind{KindService, KindConnector, KindIntegration} {
		for _, choice := range []string{"default", "disabled"} {
			t.Run(string(kind)+"/"+choice, func(t *testing.T) {
				options := testOptions(t)
				options.User = true
				registry, err := Open(t.Context(), options)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = registry.Close() })
				job, identity, key := kindFixture(t, kind)
				ctx := t.Context()
				job.TelemetryDisabled = choice == "disabled"
				// the receiving registry's preference is not the installer's choice.
				if err := registry.database.SetTelemetryEnabled(ctx, job.TelemetryDisabled); err != nil {
					t.Fatal(err)
				}
				if err := installKind(t, registry, kind, job, identity, key); err != nil {
					t.Fatal(err)
				}
				if err := registry.database.SetTelemetryEnabled(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				if err := registry.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := Open(t.Context(), options)
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				jobs, err := reopened.List(t.Context())
				if err != nil || len(jobs) != 1 || jobs[0].TelemetryDisabled != (choice != "default") {
					t.Fatalf("saved telemetry choice: %+v, err=%v", jobs, err)
				}
			})
		}
	}
}
