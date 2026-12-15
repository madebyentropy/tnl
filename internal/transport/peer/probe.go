package peer

import (
	"crypto/hmac"
	"crypto/rand"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// a full-size echo proves both peer support and delivery in both directions.
// it never contributes a health sample. older peers discard this datagram and
// keep exchanging ordinary probes and fragments. refresh only for active use.
type packetSize struct {
	challenge   [tunnelv1.MaxPeerPacketBytes]byte
	sent, until time.Time
	needed      bool
	relay       *sharedPeer
	rejections  uint64
}

// relay submission is asynchronous. an outer QUIC size rejection invalidates
// both the proof and any pending challenge on this exact registration.
func (s *packetSize) refresh() {
	if s.relay != nil {
		if n := s.relay.tooLarge.Load(); n != s.rejections {
			s.rejections = n
			s.until, s.sent = time.Time{}, time.Time{}
		}
	}
}

func (s *packetSize) proved(now time.Time) bool {
	if s == nil {
		return false
	}
	s.refresh()
	return now.Before(s.until)
}

func (e *Endpoint) probeSizeLocked(index int, p *path, now time.Time) {
	s := p.size
	if s == nil || !s.needed || !e.bindingActive || len(p.queue) == cap(p.queue) {
		return
	}
	s.refresh()
	if !s.sent.IsZero() && now.Sub(s.sent) < e.config.PathTimeout {
		return
	}
	if _, err := rand.Read(s.challenge[:16]); err != nil {
		return
	}
	if e.enqueueLocked(index, tunnelv1.PeerPacket{Kind: tunnelv1.PeerProbe, Sequence: e.seq.Add(1), Total: uint16(len(s.challenge)), Payload: s.challenge[:]}, p.revision) {
		s.sent, s.needed = now, false
	}
}

func (s *packetSize) reply(payload []byte, now time.Time, timeout time.Duration) {
	if s == nil {
		return
	}
	s.refresh()
	if s.sent.IsZero() || now.Sub(s.sent) >= timeout || !hmac.Equal(s.challenge[:], payload) {
		return
	}
	s.until, s.sent = s.sent.Add(timeout), time.Time{}
}

func (q *pathQuality) start(sequence uint64, now time.Time) bool {
	for i := range q.probes {
		probe := &q.probes[i]
		if probe.sequence == sequence {
			probe.sent = now
			return true
		}
	}
	return false
}

func (e *Endpoint) probeLocked(index int, now time.Time) {
	p := e.paths[index]
	p.quality.expire(now, e.config.PathTimeout, &p.stats)
	for i := range p.quality.probes {
		probe := &p.quality.probes[i]
		if probe.sequence != 0 {
			continue
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return
		}
		challenge := nonce
		if index < relayPathCount && e.binding.valid() {
			challenge, _ = tunnelv1.ConnectorPeerBindingProbe(e.binding.PairID, e.binding.OperationID, e.binding.Generation, e.binding.Challenge, e.config.Role, uint8(index), nonce[:])
		}
		sequence := e.seq.Add(1)
		if e.enqueueLocked(index, tunnelv1.PeerPacket{Kind: tunnelv1.PeerProbe, Sequence: sequence, Total: 16, Payload: challenge[:]}, p.revision) {
			*probe = pathProbe{sequence: sequence, nonce: nonce, challenge: challenge, queued: now}
		}
		return
	}
	// all slots still await replies. skip a tick rather than grow pending work
	// or retransmit a challenge whose RTT would then be ambiguous.
}

func (e *Endpoint) probeReplyLocked(index int, packet tunnelv1.PeerPacket, revision carrierRevision, frame []byte, now time.Time) {
	p := e.paths[index]
	if packet.BindingGeneration != uint64(e.binding.Generation) || p.failed || p.revision != revision || index == Direct && !e.bindingActive {
		return
	}
	if len(packet.Payload) == tunnelv1.MaxPeerPacketBytes {
		p.size.reply(packet.Payload, now, e.config.PathTimeout)
		return
	}
	p.quality.expire(now, e.config.PathTimeout, &p.stats)
	for i := range p.quality.probes {
		probe := &p.quality.probes[i]
		if probe.sequence == 0 || probe.sent.IsZero() || !hmac.Equal(probe.challenge[:], packet.Payload) {
			continue
		}
		p.ack, p.alive = now, true
		p.stats.RTT = now.Sub(probe.sent)
		p.stats.ProbeReplies++
		p.quality.record(qualitySample{at: now, rtt: p.stats.RTT, queue: probe.sent.Sub(probe.queued)})
		if index < relayPathCount {
			p.proof = bindingProof(index, probe.nonce, frame)
		}
		*probe = pathProbe{}
		e.chooseAtLocked(now)
		return
	}
}
