package peer

// SocketStats counts local receive-queue exhaustion across the socket's peers.
// it does not attribute drops to one peer, path, or visitor.
type SocketStats struct {
	NonQUICQueueDrops uint64
	ICEQueueDrops     uint64
}
