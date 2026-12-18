package observability

import (
	"context"
	"testing"
	"time"
)

func TestControlAdmissionMetricsExcludeRequestValues(t *testing.T) {
	m := New("control")
	defer m.Shutdown(context.Background())
	ctx := ReplaceIdentity(t.Context(), Identity{ServiceID: "private-service", TeamID: "private-team"})
	for kind := ControlAdmissionPrepare; kind <= ControlAdmissionRevoke; kind++ {
		for outcome := ControlAdmissionAdmitted; outcome <= ControlAdmissionTimeout; outcome++ {
			m.ObserveControlAdmissionContext(ctx, kind, outcome, time.Millisecond)
		}
	}
	m.ObserveControlAdmissionContext(ctx, ControlAdmissionKind(255), ControlAdmissionAdmitted, time.Second)
	m.ObserveControlAdmissionContext(ctx, ControlAdmissionPrepare, ControlAdmissionOutcome(255), time.Second)
	family := metricFamily(t, m, "tnl_control_publication_admission_duration_seconds")
	if len(family.Metric) != 7*4 {
		t.Fatal("admission metrics lost a bounded class/result or accepted an invalid value", family)
	}
	for _, sample := range family.Metric {
		if len(sample.Label) != 2 || sample.GetHistogram().GetSampleCount() != 1 {
			t.Fatal("admission metrics exported identity or conflated requests", sample)
		}
	}
}
