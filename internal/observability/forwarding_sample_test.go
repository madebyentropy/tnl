package observability

import (
	"fmt"
	"testing"
)

func TestForwardingDiagnosticSampleIsStableAndDoesNotSelectEveryConnection(t *testing.T) {
	selected := 0
	for i := range 10000 {
		id := fmt.Sprintf("vc_%022d", i)
		first := ForwardingDiagnosticSample(id)
		if first != ForwardingDiagnosticSample(id) {
			t.Fatal("cross-hop sample is unstable")
		}
		if first {
			selected++
		}
	}
	if selected == 0 || selected > 200 {
		t.Fatal("healthy-control sample is not bounded", selected)
	}
	for _, invalid := range []string{"", "secret", "vc_0123456789ABCDEFGHIJKL/", "srun_0123456789ABCDEFGHIJKLM"} {
		if ForwardingDiagnosticSample(invalid) {
			t.Fatal("sample accepted an invalid visitor ID")
		}
	}
}
