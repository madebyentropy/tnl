//go:build !tnlquicfeedback || !tnlquicbatch

package muxsession

import yamux "github.com/libp2p/go-yamux/v5"

type networkSubmissions struct{}
type streamSubmissions struct{}

func (*networkSubmissions) complete([]byte, int) {}
func (*networkSubmissions) close()               {}
func (*streamSubmissions) writeStream(_ *yamuxSession, stream *yamux.Stream, p []byte) (int, error) {
	return stream.Write(p)
}
