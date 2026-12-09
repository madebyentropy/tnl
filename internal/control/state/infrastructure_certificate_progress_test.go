package state

import (
	"errors"
	"strings"
	"testing"
)

func TestCertificateProgressInvalidPreservesSafeCause(t *testing.T) {
	cause := errors.New("secret serialized provider value")
	err := &certificateProgressInvalid{cause: cause}
	if !errors.Is(err, cause) || !errors.Is(err, ErrRelayCertificateWorkInvalid) ||
		err.Code() != "certificate.progress_invalid" || strings.Contains(err.Error(), "secret") ||
		strings.HasPrefix(err.Error(), "controlstate:") {
		t.Fatal("invalid progress did not preserve safe classification and cause")
	}
}
