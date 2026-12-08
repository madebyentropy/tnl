package daemon

import (
	"encoding/json"
	"io"

	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/observability/hostmetrics"
)

// the AWS adapter lives at daemon composition, not in the backend-neutral sampler
// or OTel owner. awslogs determines the destination region; no AWS API is called.
const hostCloudWatchNamespace = "tnl/ServingHosts"

type hostMetricsExportError struct {
	Code  string
	cause error
}

func (e *hostMetricsExportError) Error() string { return "host metrics could not be written" }
func (e *hostMetricsExportError) Unwrap() error { return e.cause }

func writeHostCloudWatch(output io.Writer, cfg daemonconfig.Config, collectorID string, sample hostmetrics.Sample) *hostMetricsExportError {
	healthy := 0
	if sample.Healthy {
		healthy = 1
	}
	record := map[string]any{
		"ClusterName": cfg.HostMetricsCloudWatchCluster, "ServiceName": cfg.HostMetricsCloudWatchService,
		"CollectorId": collectorID, "CollectorHealthy": healthy,
	}
	names := []string{"CollectorHealthy"}
	if sample.Valid {
		record["ConnectionCount"], record["ConnectionLimit"] = sample.ConnectionCount, sample.ConnectionLimit
		record["ConnectionUtilization"] = sample.ConnectionUtilization()
		record["MemoryAvailableBytes"], record["KernelUnreclaimableBytes"] = sample.MemoryAvailableBytes, sample.KernelUnreclaimableBytes
		names = append(names, "ConnectionCount", "ConnectionLimit", "ConnectionUtilization", "MemoryAvailableBytes", "KernelUnreclaimableBytes")
	}
	if sample.Healthy {
		record["DroppedPackets"] = sample.DroppedPackets
		names = append(names, "DroppedPackets")
	}
	if sample.Error != nil {
		record["error"] = map[string]any{"code": sample.Error.Code, "message": sample.Error.Error(), "retryable": sample.Error.Retryable()}
	}
	definitions := make([]map[string]any, 0, len(names))
	for _, name := range names {
		unit := "Count"
		switch name {
		case "ConnectionUtilization":
			unit = "Percent"
		case "MemoryAvailableBytes", "KernelUnreclaimableBytes":
			unit = "Bytes"
		}
		definitions = append(definitions, map[string]any{"Name": name, "Unit": unit, "StorageResolution": 1})
	}
	record["_aws"] = map[string]any{
		"Timestamp": sample.Time.UnixMilli(),
		"CloudWatchMetrics": []any{map[string]any{
			"Namespace": hostCloudWatchNamespace, "Dimensions": [][]string{{"ClusterName", "ServiceName"}}, "Metrics": definitions,
		}},
	}
	if err := json.NewEncoder(output).Encode(record); err != nil {
		return &hostMetricsExportError{Code: "host_metrics.export_failed", cause: err}
	}
	return nil
}
