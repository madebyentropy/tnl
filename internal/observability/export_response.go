//go:build !js || !wasm

package observability

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"

	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/proto"
)

func observeExportResponse(response *http.Response, observation *exportObservation) {
	response.Body = &exportResponseBody{ReadCloser: response.Body, observation: observation,
		gzip: strings.EqualFold(strings.TrimSpace(response.Header.Get("Content-Encoding")), "gzip")}
}

// observe only the bounded reply already read by the exporter. do not pre-read,
// change retry behavior, or retain receiver text after decoding its safe count.
type exportResponseBody struct {
	io.ReadCloser
	observation *exportObservation
	wire        []byte
	overflow    bool
	finished    bool
	gzip        bool
}

func (b *exportResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.finished {
		return n, err
	}
	if !b.overflow && len(b.wire)+n <= 64<<10 {
		b.wire = append(b.wire, p[:n]...)
	} else {
		b.overflow = true
		b.wire = nil
	}
	if err == io.EOF {
		b.finished = true
		b.observation.reply.Store(1)
		wire := b.wire
		if b.gzip && !b.overflow {
			reader, gzipErr := gzip.NewReader(bytes.NewReader(wire))
			if gzipErr != nil {
				b.overflow = true
			} else {
				var readErr error
				wire, readErr = io.ReadAll(io.LimitReader(reader, (64<<10)+1))
				_ = reader.Close()
				b.overflow = readErr != nil || len(wire) > 64<<10
			}
		}
		var response collectormetrics.ExportMetricsServiceResponse
		if b.overflow || proto.Unmarshal(wire, &response) != nil {
			b.observation.reply.Store(3)
		} else if partial := response.PartialSuccess; partial != nil && (partial.RejectedDataPoints != 0 || partial.ErrorMessage != "") {
			if partial.RejectedDataPoints < 0 {
				b.observation.reply.Store(3)
			} else {
				b.observation.rejected.Store(partial.RejectedDataPoints)
				if partial.RejectedDataPoints == 0 {
					b.observation.reply.Store(4)
				} else {
					b.observation.reply.Store(2)
				}
			}
		}
		b.wire = nil
	}
	return n, err
}

func observedMetricExportFailure(cause error, observation *exportObservation) *ExportFailure {
	result := metricExportFailure(cause, int(observation.status.Load()))
	if result.Classification == "response" {
		switch observation.reply.Load() {
		case 2:
			result.Classification = "partial_rejection"
			result.RejectedDataPoints = observation.rejected.Load()
		case 3:
			result.Classification = "invalid_response"
		case 4:
			result.Classification = "receiver_warning"
		}
	}
	return result
}
