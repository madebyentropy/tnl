package observability

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/metric"
)

const HostedAdoptionFreshness = 12 * time.Minute

type HostedAdoptionSnapshot struct {
	ObservedAt         time.Time
	Today, Week, Month int64
}

func (m *Metrics) ReplaceHostedAdoption(snapshot HostedAdoptionSnapshot) {
	if m == nil {
		return
	}
	for {
		previous := m.hostedAdoption.Load()
		if previous != nil && previous.ObservedAt.After(snapshot.ObservedAt) {
			return
		}
		if m.hostedAdoption.CompareAndSwap(previous, &snapshot) {
			return
		}
	}
}

func (m *Metrics) registerHostedAdoption() {
	register := func(name, description string) metric.Float64ObservableGauge {
		describe(m.meter, name, description, KindGauge, nil)
		gauge, err := m.meter.Float64ObservableGauge(name, metric.WithDescription(description))
		if err != nil {
			panic(err)
		}
		return gauge
	}
	const details = "Distinct OIDC accounts owning a service with a ready service run active during the current partial UTC calendar-day window, after configured internal exclusions. Server-verified readiness is not visitor-byte success or a person count. Use only the newest fresh control sample; never sum replicas. Absent until explicitly enabled and after twelve minutes without a successful sample."
	today := register("tnl_control_hosted_accounts_1d", details)
	week := register("tnl_control_hosted_accounts_7d", details)
	month := register("tnl_control_hosted_accounts_30d", details)
	observed := register("tnl_control_hosted_adoption_observed_timestamp_seconds", "Source time of the last complete enabled hosted-account adoption sample. Absent before success; contains no identities or installation IDs.")
	_, err := m.meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		snapshot := m.hostedAdoption.Load()
		if snapshot == nil {
			return nil
		}
		observer.ObserveFloat64(observed, routingTimestamp(snapshot.ObservedAt))
		if time.Since(snapshot.ObservedAt) > HostedAdoptionFreshness {
			return nil
		}
		observer.ObserveFloat64(today, float64(snapshot.Today))
		observer.ObserveFloat64(week, float64(snapshot.Week))
		observer.ObserveFloat64(month, float64(snapshot.Month))
		return nil
	}, today, week, month, observed)
	if err != nil {
		panic(err)
	}
}
