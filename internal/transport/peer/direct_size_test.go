package peer

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestDirectPacketSizeNeedsFreshProofIndependentOfHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		e := selectionEndpoint(t, pathselection.PreferDirect, now)
		p := e.paths[Direct]
		p.size = &packetSize{needed: true}
		auth := tunnelv1.NewPeerPacketAuth(e.config.Key).WithWholeDirect()
		next := func() tunnelv1.PeerPacket {
			t.Helper()
			if len(p.queue) == 0 {
				t.Fatal("missing direct packet")
			}
			packet, err := auth.Verify((<-p.queue).data)
			if err != nil {
				t.Fatal(err)
			}
			return packet
		}
		data := bytes.Repeat([]byte{42}, tunnelv1.MaxPeerPacketBytes)
		write := func(whole bool) {
			t.Helper()
			if n, err := e.WriteTo(data, e.RemoteAddr()); n != len(data) || err != nil {
				t.Fatal(n, err)
			}
			first := next()
			if whole {
				if !bytes.Equal(first.Payload, data) || len(p.queue) != 0 {
					t.Fatal("proved path fragmented a packet")
				}
			} else {
				second := next()
				if first.Sequence != second.Sequence || first.Fragment != 0 || second.Fragment != 1 ||
					!bytes.Equal(append(bytes.Clone(first.Payload), second.Payload...), data) {
					t.Fatal("unproved path did not send legacy fragments")
				}
			}
		}
		e.probeSizeLocked(Direct, p, now)
		reply := next()
		if reply.Kind != tunnelv1.PeerProbe || len(reply.Payload) != len(data) {
			t.Fatal("size probe did not cover a full datagram")
		}
		reply.Kind = tunnelv1.PeerProbeReply
		reply.Payload[0] ^= 1
		e.probeReplyLocked(Direct, reply, p.revision, nil, now)
		write(false)
		e.probeSizeLocked(Direct, p, now.Add(e.config.ProbeInterval))
		if len(p.queue) != 0 {
			t.Fatal("a probe tick replaced an outstanding challenge")
		}
		reply.Payload[0] ^= 1
		e.probeReplyLocked(Direct, reply, carrierRevision{}, nil, now)
		write(false)
		e.probeReplyLocked(Direct, reply, p.revision, nil, now)
		write(true)
		e.probeSizeLocked(Direct, p, now)
		late := next()
		late.Kind = tunnelv1.PeerProbeReply
		time.Sleep(e.config.PathTimeout)
		p.ack = time.Now()
		e.probeReplyLocked(Direct, late, p.revision, nil, time.Now())
		e.probeReplyLocked(Direct, reply, p.revision, nil, time.Now())
		write(false)
		if p.stats.ProbeReplies != 0 || p.stats.UnansweredProbes != 0 || p.quality.next != 0 {
			t.Fatal("size discovery affected path scoring")
		}
		e.probeSizeLocked(Direct, p, time.Now())
		fresh := next()
		fresh.Kind = tunnelv1.PeerProbeReply
		e.probeReplyLocked(Direct, fresh, p.revision, nil, time.Now())
		write(true)
		e.probeSizeLocked(Direct, p, time.Now())
		pending := next()
		pending.Kind = tunnelv1.PeerProbeReply
		p.recordSendLocked(queuedFrame{revision: p.revision}, true, 3, 2)
		e.probeReplyLocked(Direct, pending, p.revision, nil, time.Now())
		write(false)
		if p.stats.SentFrames != 2 || p.stats.DroppedFrames != 1 {
			t.Fatal("partial burst was not accounted per datagram", p.stats)
		}
		e.probeSizeLocked(Direct, p, time.Now())
		fresh = next()
		fresh.Kind = tunnelv1.PeerProbeReply
		e.probeReplyLocked(Direct, fresh, p.revision, nil, time.Now())
		write(true)
		previous := p.revision
		replacement, remote := memoryPair()
		defer remote.Close()
		if err := e.InstallDirect(e.binding, replacement, testDirectConsent); err != nil {
			t.Fatal(err)
		}
		p.ack, p.alive = time.Now(), true
		e.probeReplyLocked(Direct, fresh, previous, nil, time.Now())
		write(false)
	})
}

func TestDirectWholeAndFragmentedPacketsShareReplayWindow(t *testing.T) {
	e := &Endpoint{input: make(chan queuedPacket, packetQueue)}
	p := new(path)
	e.paths[Direct] = p
	data := bytes.Repeat([]byte{42}, tunnelv1.MaxPeerPacketBytes)
	for _, seq := range []uint64{1, 2} {
		packet := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Path: Direct, Sequence: seq, Total: uint16(len(data)), Payload: data}
		first, last := packet, packet
		first.Payload = data[:tunnelv1.PeerFragmentBytes]
		last.Payload, last.Fragment = data[tunnelv1.PeerFragmentBytes:], 1
		if seq == 1 {
			e.assemble(p, packet, carrierRevision{})
		}
		e.assemble(p, last, carrierRevision{})
		e.assemble(p, first, carrierRevision{})
		e.assemble(p, packet, carrierRevision{})
		if len(e.input) != 1 || !bytes.Equal((<-e.input).data, data) {
			t.Fatal("mixed packet shapes lost or duplicated application data")
		}
	}
}
