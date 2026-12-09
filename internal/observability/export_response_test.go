//go:build !js || !wasm

package observability

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/proto"
)

func TestMetricResponseObservationPreservesBodyCauseAndSafeClassification(t *testing.T) {
	partial, _ := proto.Marshal(&collectormetrics.ExportMetricsServiceResponse{
		PartialSuccess: &collectormetrics.ExportMetricsPartialSuccess{RejectedDataPoints: 7, ErrorMessage: "secret metric rejection"},
	})
	warning, _ := proto.Marshal(&collectormetrics.ExportMetricsServiceResponse{
		PartialSuccess: &collectormetrics.ExportMetricsPartialSuccess{ErrorMessage: "secret receiver warning"},
	})
	var compressed bytes.Buffer
	gzipWriter := gzip.NewWriter(&compressed)
	_, _ = gzipWriter.Write(partial)
	_ = gzipWriter.Close()
	for _, test := range []struct {
		name, class string
		wire        []byte
		rejected    int64
	}{
		{"partial", "partial_rejection", partial, 7},
		{"gzip", "partial_rejection", compressed.Bytes(), 7},
		{"warning", "receiver_warning", warning, 0},
		{"invalid", "invalid_response", []byte("secret invalid reply"), 0},
		{"oversized", "invalid_response", bytes.Repeat([]byte("secret"), 20000), 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			observation := new(exportObservation)
			observation.status.Store(http.StatusOK)
			response := &http.Response{Body: io.NopCloser(bytes.NewReader(test.wire)), Header: make(http.Header)}
			if test.name == "gzip" {
				response.Header.Set("Content-Encoding", "gzip")
			}
			observeExportResponse(response, observation)
			body, err := io.ReadAll(response.Body)
			if err != nil || !bytes.Equal(body, test.wire) {
				t.Fatal("observation changed receiver bytes", err)
			}
			// the exporter probes EOF again after its bounded response copy.
			var extra [1]byte
			_, _ = response.Body.Read(extra[:])
			cause := errors.New("secret exporter error")
			result := observedMetricExportFailure(cause, observation)
			if result.Classification != test.class || result.RejectedDataPoints != test.rejected || result.Retryable || !errors.Is(result, cause) {
				t.Fatal("response lost classification or original cause", result)
			}
			if strings.Contains(result.Error(), "secret") {
				t.Fatal("response exposed receiver text")
			}
		})
	}
}
