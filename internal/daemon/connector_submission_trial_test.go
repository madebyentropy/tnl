//go:build tnlquicfeedback && tnlquicbatch

package daemon

import "github.com/madebyentropy/tnl/internal/transport/muxsession"

// probe observation wraps reads only. keep the same writer and record
// boundaries when the connector replaces its WSS session.
func (s *observedConnectorStream) WriteRecords(p []byte, records []muxsession.RecordSubmission) (int, error) {
	return muxsession.WriteRecords(s.Stream, p, records)
}
