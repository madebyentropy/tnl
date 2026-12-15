package peer

import "log/slog"

// PacketStats is a detached observation of the whole peer, not one visitor.
type PacketStats struct {
	SelectedPath int
	Paths        [deliveryPathCount]PathStats
	Healthy      [deliveryPathCount]bool
}

func (e *Endpoint) PacketStats() PacketStats {
	stats := PacketStats{SelectedPath: e.LastSelectedPath()}
	for index := range stats.Paths {
		stats.Paths[index], stats.Healthy[index] = e.Stats(index), e.PathHealthy(index)
	}
	return stats
}

func (s PacketStats) AppendLogFields(fields []slog.Attr) []slog.Attr {
	names := [deliveryPathCount]string{RelayA: "relay_a", RelayB: "relay_b", Direct: "direct"}
	fields = append(fields, slog.String("peer_selected_path", names[s.SelectedPath]))
	for index, name := range names {
		stats, prefix := s.Paths[index], "peer_"+name+"_"
		fields = append(fields,
			slog.Bool(prefix+"healthy", s.Healthy[index]),
			slog.Uint64(prefix+"sent_frames", stats.SentFrames),
			slog.Uint64(prefix+"received_frames", stats.ReceivedFrames),
			slog.Uint64(prefix+"dropped_frames", stats.DroppedFrames),
			slog.Uint64(prefix+"queue_drops", stats.QueueDrops),
			slog.Uint64(prefix+"unanswered_probes", stats.UnansweredProbes))
	}
	return fields
}

// SocketStats counts local receive-queue exhaustion across the socket's peers.
// it does not attribute drops to one peer, path, or visitor.
type SocketStats struct {
	NonQUICQueueDrops uint64
	ICEQueueDrops     uint64
	RelayQueueDrops   uint64
}

func (s SocketStats) AppendLogFields(fields []slog.Attr) []slog.Attr {
	return append(fields,
		slog.Uint64("socket_non_quic_queue_drops", s.NonQUICQueueDrops),
		slog.Uint64("socket_ice_queue_drops", s.ICEQueueDrops),
		slog.Uint64("socket_relay_queue_drops", s.RelayQueueDrops))
}
