package peer

import (
	"crypto/hmac"
	"crypto/rand"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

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
