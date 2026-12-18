package tunnel

import "github.com/madebyentropy/tnl/internal/transport/muxsession"

// ConnectorHelloStopped reports this exact hello's locally interrupted i/o. a
// received rejection, independent failure, or failed owned close has no such fact.
func ConnectorHelloStopped(err, cause error) bool {
	return connectorControlStopped(err, cause, connectorStopHello)
}

// ConnectorExchangeEndedNormally reports a hello reply or activation exchange
// interrupted by a normal session end before owned cleanup. only the exact
// result carries this evidence; it grants neither authority nor a retry.
func ConnectorExchangeEndedNormally(err error) bool {
	_, ok := err.(*connectorExchangeEnd)
	return ok
}

type connectorExchangeEnd struct{ err error }

func (e *connectorExchangeEnd) Error() string { return e.err.Error() }
func (e *connectorExchangeEnd) Unwrap() error { return e.err }

func connectorSessionEndedNormally(transport muxsession.Session, operation error) bool {
	if !muxsession.NormalSessionCloseOnly(operation) {
		return false
	}
	select {
	case <-transport.Done():
		return muxsession.NormalSessionCloseOnly(transport.Err())
	default:
		return false
	}
}

func connectorExchangeResult(err error, endedNormally bool) error {
	if err != nil && endedNormally {
		return &connectorExchangeEnd{err: err}
	}
	return err
}
