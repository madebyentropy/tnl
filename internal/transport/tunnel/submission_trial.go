//go:build tnlquicfeedback && tnlquicbatch

package tunnel

import "github.com/madebyentropy/tnl/internal/transport/muxsession"

// the dispatcher prefix affects reads only. the underlying yamux stream
// owns the byte offsets for the lifetime of this installation.
func (s *prefixedStream) WriteRecords(p []byte, records []muxsession.RecordSubmission) (int, error) {
	return muxsession.WriteRecords(s.Stream, p, records)
}
