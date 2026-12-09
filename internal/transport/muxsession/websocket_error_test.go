package muxsession

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"
)

func TestWebSocketFailureClassificationPreservesCauseAndSafeOutput(t *testing.T) {
	cause := errors.New("secret proxy response body")
	for _, test := range []struct {
		code   string
		status int
		cause  error
		retry  bool
	}{
		{"upgrade_failed", 503, cause, true},
		{"upgrade_failed", 429, cause, true},
		{"upgrade_failed", 401, cause, false},
		{"upgrade_failed", 307, cause, false},
		{"upgrade_failed", 0, io.EOF, true},
		{"upgrade_failed", 0, nil, false},
		{"upgrade_failed", 0, context.Canceled, false},
		{"upgrade_failed", 0, &tls.CertificateVerificationError{Err: cause}, false},
		{"host_upgrade_failed", 0, nil, true},
		{"host_upgrade_failed", 401, nil, false},
		{"host_upgrade_failed", 0, cause, false},
		{"subprotocol_invalid", 101, cause, false},
	} {
		problem := &WebSocketError{Code: test.code, Status: test.status, Err: test.cause}
		if problem.Retryable() != test.retry || problem.Unwrap() != test.cause ||
			test.cause != nil && !errors.Is(problem, test.cause) ||
			problem.Error() != "relay websocket "+test.code {
			t.Fatal("lost classification, cause, or safe output", problem)
		}
	}
}
