package tunnel

import "github.com/madebyentropy/tnl/internal/transport/muxsession"

func (s *Session) RTT() muxsession.RTTSample {
	if reporter, ok := s.transport.(muxsession.RTTReporter); ok {
		return reporter.RTT()
	}
	return muxsession.RTTSample{}
}
