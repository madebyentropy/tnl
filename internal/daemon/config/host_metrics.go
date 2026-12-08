package config

import (
	"errors"
	"runtime"
	"strings"

	"github.com/madebyentropy/tnl/internal/failure"
)

func (c Config) validateHostMetrics() error {
	if c.HostMetrics && runtime.GOOS != "linux" {
		return failure.WrapSetting("configure host metrics", failure.ServerConfigInvalid, failure.SettingHostMetrics, errors.New("host metrics require Linux"))
	}
	cluster, service := c.HostMetricsCloudWatchCluster, c.HostMetricsCloudWatchService
	if cluster == "" && service == "" {
		return nil
	}
	if !c.HostMetrics {
		return failure.WrapSetting("configure host metrics", failure.ServerConfigInvalid, failure.SettingHostMetrics, errors.New("CloudWatch output requires host metrics"))
	}
	for _, setting := range []struct {
		name  failure.Setting
		value string
	}{
		{failure.SettingHostMetricsCWCluster, cluster},
		{failure.SettingHostMetricsCWService, service},
	} {
		if len(setting.value) == 0 || len(setting.value) > 255 || strings.IndexFunc(setting.value, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-')
		}) != -1 {
			return failure.WrapSetting("configure host metrics", failure.ServerConfigInvalid, setting.name, errors.New("CloudWatch output requires cluster and service names"))
		}
	}
	return nil
}
