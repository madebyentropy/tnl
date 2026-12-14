package daemon

import (
	"fmt"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/ingress/clienthello"
)

func TestIngressInspectionFieldsKeepCodeCauseAndCorrelationSeparate(t *testing.T) {
	value := ingress.EarlyClose{
		Reason: "malformed_client_hello", Result: "reset", NativeCode: "ECONNRESET",
		Inspection: &clienthello.Inspection{Stage: "record_payload", Bytes: 64, Records: 1, ClientHelloID: [16]byte{1}},
	}
	fields := ingressEarlyCloseFields("ir_fixture", value, 2)
	line := fmt.Sprint(fields)
	for _, expected := range []string{"close_trigger=malformed_client_hello", "inspection_result=reset", "native_code=ECONNRESET", "inspection_bytes=64", "inspection_records=1", "client_hello_id=01000000000000000000000000000000", "suppressed=2"} {
		if !strings.Contains(line, expected) {
			t.Fatal("missing safe inspection field", expected)
		}
	}
	if len(ingressEarlyCloseFields("ir_fixture", ingress.EarlyClose{Reason: "draining"}, 0)) != 3 {
		t.Fatal("non-inspection close acquired invented TLS facts")
	}
}
