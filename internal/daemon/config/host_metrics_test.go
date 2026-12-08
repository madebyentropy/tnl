package config

import (
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/failure"
)

func TestHostMetricsConfigurationIsExplicitAndValidated(t *testing.T) {
	for _, role := range []Role{RoleControl, RoleIngress, RoleRelay, RoleStandalone} {
		for _, name := range []string{"host_metrics", "host_metrics_cloudwatch_cluster", "host_metrics_cloudwatch_service"} {
			if !SettingApplies(name, role) {
				t.Fatal("host metrics unavailable to role", role, name)
			}
		}
	}
	for _, cfg := range []Config{{}, {HostMetrics: runtime.GOOS == "linux"}, {HostMetrics: true, HostMetricsCloudWatchCluster: "cluster", HostMetricsCloudWatchService: "relay"}} {
		err := cfg.validateHostMetrics()
		if cfg.HostMetrics && runtime.GOOS != "linux" {
			if err == nil {
				t.Fatal("accepted unsupported platform")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, cfg := range []Config{
		{HostMetricsCloudWatchCluster: "cluster", HostMetricsCloudWatchService: "relay"},
		{HostMetrics: true, HostMetricsCloudWatchCluster: "cluster"},
		{HostMetrics: true, HostMetricsCloudWatchService: "relay"},
		{HostMetrics: true, HostMetricsCloudWatchCluster: "secret\nforged", HostMetricsCloudWatchService: "relay"},
		{HostMetrics: true, HostMetricsCloudWatchCluster: strings.Repeat("x", 256), HostMetricsCloudWatchService: "relay"},
	} {
		err := cfg.validateHostMetrics()
		reason, def, ok := failure.Describe(err)
		typed, _ := failure.Of(err)
		if !ok || reason != failure.ServerConfigInvalid || def.Retry != failure.RetryAfterChange || errors.Unwrap(err) == nil || typed.Setting() == "" {
			t.Fatal("incorrect classification", err)
		}
		if strings.Contains(failure.SafeMessage(err, failure.Unexpected), "secret") {
			t.Fatal("diagnostic exposed value")
		}
	}
}
