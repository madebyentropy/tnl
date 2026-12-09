package observability

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
)

type exportObservationKey struct{}

type exportObservation struct {
	status   atomic.Int64
	reply    atomic.Int32
	rejected atomic.Int64
}

// exportTransport observes the status and bounded reply consumed by the
// exporter. it retains no endpoints and does not change retry decisions.
type exportTransport struct{ base *http.Transport }

func (t exportTransport) CloseIdleConnections() { t.base.CloseIdleConnections() }

func (t exportTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	observation, _ := request.Context().Value(exportObservationKey{}).(*exportObservation)
	if observation != nil {
		observation.status.Store(0)
		observation.reply.Store(0)
		observation.rejected.Store(0)
	}
	response, err := t.base.RoundTrip(request)
	if observation != nil && response != nil {
		observation.status.Store(int64(response.StatusCode))
		if response.StatusCode >= 200 && response.StatusCode <= 299 && response.Body != nil {
			observeExportResponse(response, observation)
		}
	}
	return response, err
}

// ExportFailure retains the provider cause but renders only bounded classifications.
type ExportFailure struct {
	Code               string
	Classification     string
	Retryable          bool
	HTTPStatus         int
	RejectedDataPoints int64
	cause              error
}

func (e *ExportFailure) Error() string {
	message := fmt.Sprintf("metrics export failed code=%s classification=%s retryable=%t", e.Code, e.Classification, e.Retryable)
	if e.HTTPStatus >= 100 && e.HTTPStatus <= 599 {
		message += fmt.Sprintf(" http_status=%d", e.HTTPStatus)
	}
	if e.Classification == "partial_rejection" {
		message += fmt.Sprintf(" rejected_data_points=%d", e.RejectedDataPoints)
	}
	return message
}

func (e *ExportFailure) GoString() string { return e.Error() }
func (e *ExportFailure) Unwrap() error    { return e.cause }

func metricExportFailure(cause error, status int) *ExportFailure {
	var classified *ExportFailure
	if errors.As(cause, &classified) {
		return &ExportFailure{Code: classified.Code, Classification: classified.Classification, Retryable: classified.Retryable, HTTPStatus: classified.HTTPStatus, RejectedDataPoints: classified.RejectedDataPoints, cause: cause}
	}
	result := &ExportFailure{Code: "observability.metrics_export_failed", Classification: "export", HTTPStatus: status, cause: cause}
	var network net.Error
	var certificate x509.CertificateInvalidError
	var authority x509.UnknownAuthorityError
	switch {
	case errors.Is(cause, context.Canceled):
		result.Classification = "canceled"
	case errors.Is(cause, context.DeadlineExceeded), errors.As(cause, &network) && network.Timeout():
		result.Classification, result.Retryable = "timeout", true
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		result.Classification = "authorization"
	case status == http.StatusTooManyRequests:
		result.Classification, result.Retryable = "throttled", true
	case status >= 500 && status <= 599:
		result.Classification, result.Retryable = "receiver_unavailable", true
	case status >= 400 && status <= 499:
		result.Classification = "request_rejected"
	case status >= 200 && status <= 299:
		// a successful HTTP exchange can still reject OTLP points or return an
		// invalid reply. do not classify either by parsing provider error text.
		result.Classification = "response"
	case errors.As(cause, &certificate), errors.As(cause, &authority):
		result.Classification = "tls"
	case errors.As(cause, &network):
		result.Classification, result.Retryable = "transport", true
	}
	return result
}
