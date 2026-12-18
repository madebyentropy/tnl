//go:build !tnlquicbatch

package peer

func (*SessionTransport) endpointPacketIO() bool { return false }
func (*SessionTransport) configureVirtualBatch() {}
