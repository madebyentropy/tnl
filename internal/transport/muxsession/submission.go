//go:build !tnlquicfeedback || !tnlquicbatch

package muxsession

type networkSubmissions struct{}
type streamSubmissions struct{}

func (*networkSubmissions) complete([]byte, int)         {}
func (*networkSubmissions) close()                       {}
func (s *yamuxStream) writeStream(p []byte) (int, error) { return s.Stream.Write(p) }
