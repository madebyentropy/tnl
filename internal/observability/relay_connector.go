package observability

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/metric"
)

type connectorPacketOptions struct {
	direction string
	io, bytes [1]metric.AddOption
}

type ConnectorDeliveryOperation uint8

const (
	ConnectorDeliveryClaim ConnectorDeliveryOperation = iota + 1
	ConnectorDeliveryActivate
	ConnectorDeliveryRenew
	ConnectorDeliverySession
)

func (operation ConnectorDeliveryOperation) String() string {
	switch operation {
	case ConnectorDeliveryClaim:
		return "claim"
	case ConnectorDeliveryActivate:
		return "activate"
	case ConnectorDeliveryRenew:
		return "renew"
	case ConnectorDeliverySession:
		return "session"
	default:
		return ""
	}
}

func (m *Metrics) initRelayConnector() {
	m.connectorOperations = newHistogram(m.meter, "tnl_relay_connector_operation_duration_seconds", "Relay connector-delivery claim, activation, renewal and control-session lifetime. Counts candidates independently, not application connections or end-to-end success.", append(DurationBucketsSeconds(), 300, 600, 1800, 3600, 21600, 86400), connectorOperation, OutcomeKey)
	m.connectorOperationCount = newCounter(m.meter, "tnl_relay_connector_operations_total", "Relay connector-delivery operation outcomes, including idle zero counters. Counts candidates and retries separately, not application connections.", connectorOperation, OutcomeKey)
	for _, operation := range []ConnectorDeliveryOperation{ConnectorDeliveryClaim, ConnectorDeliveryActivate, ConnectorDeliveryRenew, ConnectorDeliverySession} {
		for _, outcome := range []Outcome{Success, Denied, Rejected, Timeout, Canceled, Error} {
			m.connectorOperationCount.With(connectorOperation.Dimension(operation.String()), OutcomeKey.Dimension(outcome)).Add(0)
		}
	}
	m.connectorSessions = newGauge(m.meter, "tnl_relay_connector_sessions", "Open connector packet/control sessions by prepared or active authorization. Active does not mean selected or carrying traffic; a pair can use multiple relay candidates.", State)
	m.connectorReservations = newGauge(m.meter, "tnl_relay_connector_session_reservations", "Reserved connector admission slots, including setup and candidate sessions; not visitor connections.")
	m.connectorPacketIO = newCounter(m.meter, "tnl_relay_connector_packet_io_total", "Admitted packet receives, terminal receive errors and attempted sends at the connector-facing relay carrier, by direction and outcome. Includes protocol packets, not application request results.", Direction, OutcomeKey)
	m.connectorPacketBytes = newCounter(m.meter, "tnl_relay_connector_packet_bytes_total", "Successfully received or sent encrypted connector packet bytes including packet framing; not customer payload size or bandwidth while using a direct path.", Direction)
	// bind the two success series once. each packet still records both
	// measurements immediately, without rebuilding attribute sets.
	for i, direction := range []string{"visitor_to_publisher", "publisher_to_visitor"} {
		options := &m.connectorPacketSuccess[i]
		options.direction = direction
		options.io[0] = metric.WithAttributeSet(m.connectorPacketIO.With(Direction.Dimension(direction), OutcomeKey.Dimension(Success)).attrs)
		options.bytes[0] = metric.WithAttributeSet(m.connectorPacketBytes.With(Direction.Dimension(direction)).attrs)
	}
	m.connectorSessions.With(State.Dimension(StatePending)).Set(0)
	m.connectorSessions.With(State.Dimension(StateActive)).Set(0)
	m.connectorReservations.Set(0)
}

func (m *Metrics) ObserveRelayConnectorOperation(operation ConnectorDeliveryOperation, err error, elapsed time.Duration) {
	if m != nil && operation.String() != "" && elapsed >= 0 {
		outcome := connectorDeliveryOutcome(err)
		m.connectorOperations.With(connectorOperation.Dimension(operation.String()), OutcomeKey.Dimension(outcome)).Observe(elapsed.Seconds())
		m.connectorOperationCount.With(connectorOperation.Dimension(operation.String()), OutcomeKey.Dimension(outcome)).Inc()
	}
}

func (m *Metrics) AddRelayConnectorSessions(active bool, delta int) {
	if m == nil {
		return
	}
	state := StatePending
	if active {
		state = StateActive
	}
	m.connectorSessions.With(State.Dimension(state)).Add(float64(delta))
}

func (m *Metrics) AddRelayConnectorReservations(delta int) {
	if m != nil {
		m.connectorReservations.Add(float64(delta))
	}
}

func (m *Metrics) RegisterRelayConnectorCapacity(limit, perRun, perLeg int) {
	if m != nil && limit > 0 && perRun > 0 && perLeg > 0 {
		// standalone composes two relay acceptors in one metrics owner.
		m.capacityLimits.With(CapacityResource.Dimension("connector_sessions")).Add(float64(limit))
		m.SetCapacityLimit("connector_run_sessions", int64(perRun))
		m.SetCapacityLimit("connector_leg_sessions", int64(perLeg))
	}
}

func (m *Metrics) ObserveRelayConnectorCapacityRejection(scope string) {
	if m == nil {
		return
	}
	switch scope {
	case "process":
		m.IncCapacityRejection("connector_sessions")
	case "run":
		m.IncCapacityRejection("connector_run_sessions")
	case "leg":
		m.IncCapacityRejection("connector_leg_sessions")
	}
}

func (m *Metrics) ObserveRelayConnectorPacket(toConnector bool, size int, err error) {
	if m == nil || size < 0 {
		return
	}
	options := &m.connectorPacketSuccess[0]
	if toConnector {
		options = &m.connectorPacketSuccess[1]
	}
	if err != nil {
		m.connectorPacketIO.With(Direction.Dimension(options.direction), OutcomeKey.Dimension(connectorDeliveryOutcome(err))).Inc()
		return
	}
	m.connectorPacketIO.instrument.Add(context.Background(), 1, options.io[:]...)
	m.connectorPacketBytes.instrument.Add(context.Background(), float64(size), options.bytes[:]...)
}

// a joined cleanup or operation failure is not cancellation-only. keep the
// original error untouched; rank fixed outcomes without exporting cause text.
func connectorDeliveryOutcome(err error) Outcome {
	rank := func(outcome Outcome) int {
		switch outcome {
		case Error:
			return 5
		case Denied:
			return 4
		case Rejected:
			return 3
		case Timeout:
			return 2
		case Canceled:
			return 1
		default:
			return 0
		}
	}
	var joined func(error) (Outcome, bool)
	joined = func(cause error) (Outcome, bool) {
		switch wrapped := cause.(type) {
		case interface{ Unwrap() []error }:
			children := wrapped.Unwrap()
			if len(children) == 0 {
				return Success, false
			}
			result := Success
			for _, child := range children {
				outcome := connectorDeliveryOutcome(child)
				if rank(outcome) > rank(result) {
					result = outcome
				}
			}
			return result, true
		case interface{ Unwrap() error }:
			return joined(wrapped.Unwrap())
		default:
			return Success, false
		}
	}
	if result, ok := joined(err); ok {
		return result
	}
	return ErrorOutcome(err)
}
