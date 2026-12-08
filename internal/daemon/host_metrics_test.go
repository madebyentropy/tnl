package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/hostmetrics"
)

func TestHostCloudWatchPreservesRegionalScalingContract(t *testing.T) {
	cfg := daemonconfig.Config{HostMetricsCloudWatchCluster: "cluster", HostMetricsCloudWatchService: "ingress"}
	snapshot := hostmetrics.Snapshot{ConnectionCount: 32768, ConnectionLimit: 65536, MemoryAvailableBytes: 1024, KernelUnreclaimableBytes: 512, Drops: []uint64{100}}
	var sampler hostmetrics.Sampler
	now := time.UnixMilli(1700000000000)
	take := func() hostmetrics.Sample {
		return sampler.Sample(now, func() (hostmetrics.Snapshot, error) { return snapshot, nil })
	}
	initial := take()
	snapshot.Drops = []uint64{103}
	stable := take()
	idle := take()
	snapshot.Drops = []uint64{0}
	reset := take()
	failed := sampler.Sample(now, func() (hostmetrics.Snapshot, error) { return hostmetrics.Snapshot{}, errors.New("secret\nforged") })
	for _, sample := range []hostmetrics.Sample{initial, stable, idle, reset, failed} {
		var output bytes.Buffer
		if err := writeHostCloudWatch(&output, cfg, "collector", sample); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(output.Bytes(), []byte("secret")) || bytes.Count(output.Bytes(), []byte("\n")) != 1 {
			t.Fatal("unsafe or multiline EMF", output.String())
		}
		var record map[string]any
		if err := json.Unmarshal(output.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		if record["ClusterName"] != "cluster" || record["ServiceName"] != "ingress" || record["CollectorId"] != "collector" {
			t.Fatal(record)
		}
		aws := record["_aws"].(map[string]any)
		definition := aws["CloudWatchMetrics"].([]any)[0].(map[string]any)
		if aws["Timestamp"] != float64(now.UnixMilli()) || definition["Namespace"] != "tnl/ServingHosts" {
			t.Fatal(aws)
		}
		dimensions, _ := json.Marshal(definition["Dimensions"])
		if string(dimensions) != `[["ClusterName","ServiceName"]]` {
			t.Fatal("changed dimensions", string(dimensions))
		}
		metrics := definition["Metrics"].([]any)
		expectedNames := map[string]string{"CollectorHealthy": "Count"}
		if sample.Valid {
			expectedNames["ConnectionCount"], expectedNames["ConnectionLimit"] = "Count", "Count"
			expectedNames["ConnectionUtilization"] = "Percent"
			expectedNames["MemoryAvailableBytes"], expectedNames["KernelUnreclaimableBytes"] = "Bytes", "Bytes"
			if record["ConnectionUtilization"] != float64(50) {
				t.Fatal(record)
			}
		} else if len(metrics) != 1 || record["ConnectionCount"] != nil {
			t.Fatal("failed read emitted measurements", record)
		}
		if sample.Healthy {
			expectedNames["DroppedPackets"] = "Count"
			if record["DroppedPackets"] != float64(sample.DroppedPackets) || record["CollectorHealthy"] != float64(1) {
				t.Fatal(record)
			}
		} else if record["DroppedPackets"] != nil || record["CollectorHealthy"] != float64(0) {
			t.Fatal("unknown baseline claimed drop-free interval", record)
		}
		if len(metrics) != len(expectedNames) {
			t.Fatal(metrics)
		}
		for _, metric := range metrics {
			metric := metric.(map[string]any)
			if unit, ok := expectedNames[metric["Name"].(string)]; !ok || metric["Unit"] != unit || metric["StorageResolution"] != float64(1) {
				t.Fatal(metric)
			}
		}
		if sample.Error != nil {
			failure := record["error"].(map[string]any)
			if failure["code"] != "host_metrics.read_failed" || failure["retryable"] != true || failure["message"] != "host counters could not be read" {
				t.Fatal(failure)
			}
		}
	}
}

type failedHostWriter struct{ cause error }

func (w failedHostWriter) Write([]byte) (int, error) { return 0, w.cause }

func TestHostCloudWatchWriteFailureRetainsCauseWithoutRenderingIt(t *testing.T) {
	cause := errors.New("secret payload")
	err := writeHostCloudWatch(failedHostWriter{cause}, daemonconfig.Config{}, "", hostmetrics.Sample{})
	if err == nil || err.Code != "host_metrics.export_failed" || !errors.Is(err, cause) || strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
}

func TestHostMetricsSamplesOncePerTickAndJoinsOnCancellation(t *testing.T) {
	if hostmetrics.Interval != 10*time.Second {
		t.Fatal("regional coverage requires six scheduled samples per minute")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ticks := make(chan time.Time)
	observed := make(chan struct{})
	done := make(chan struct{})
	m := observability.New("relay")
	defer m.Shutdown(context.Background())
	go func() {
		defer close(done)
		runHostMetrics(ctx, daemonconfig.Config{}, m, "", io.Discard, func() (hostmetrics.Snapshot, error) {
			observed <- struct{}{}
			return hostmetrics.Snapshot{ConnectionLimit: 100, Drops: []uint64{999}}, nil
		}, ticks)
	}()
	<-observed
	for range 2 {
		_, _ = m.Gather()
	}
	select {
	case <-observed:
		t.Fatal("scrape sampled host counters")
	default:
	}
	ticks <- time.Now()
	<-observed
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sampler did not join after cancellation")
	}
}

func TestHostMetricsReadAndExportFailuresDoNotStopSampling(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ticks := make(chan time.Time)
	observed := make(chan struct{})
	done := make(chan struct{})
	cfg := daemonconfig.Config{HostMetricsCloudWatchCluster: "cluster", HostMetricsCloudWatchService: "relay"}
	go func() {
		defer close(done)
		runHostMetrics(ctx, cfg, nil, "", failedHostWriter{errors.New("secret writer")}, func() (hostmetrics.Snapshot, error) {
			observed <- struct{}{}
			return hostmetrics.Snapshot{}, errors.New("secret read")
		}, ticks)
	}()
	<-observed
	ticks <- time.Now()
	<-observed
	cancel()
	<-done
}
