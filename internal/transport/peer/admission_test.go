package peer

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type admissionDatagrams struct {
	recordingDatagrams
	in chan []byte
}

func (d admissionDatagrams) ReceiveDatagrams(ctx context.Context, dst []muxsession.OwnedDatagram) (int, error) {
	select {
	case b := <-d.in:
		dst[0] = muxsession.OwnedDatagram{Data: b}
	case <-ctx.Done():
		return 0, context.Cause(ctx)
	}
	n := 1 + min(len(d.in), len(dst)-1)
	for i := 1; i < n; i++ {
		dst[i] = muxsession.OwnedDatagram{Data: <-d.in}
	}
	return n, nil
}

func TestPeerForwardedEnvelopeKeepsDestinationAuthorityAndKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	src := admissionDatagrams{in: make(chan []byte, 1)}
	reader, err := NewSharedDatagrams(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	out, in := sharedBinding(t, 1, RelayA)
	c, err := reader.Register(in)
	if err != nil {
		t.Fatal(err)
	}
	frame := signedFrame(t, out)
	wire, err := tunnelv1.NewRelayDatagramAuth(out.Key).Seal(out.Delivery, frame)
	if err != nil {
		t.Fatal(err)
	}
	src.in <- wire
	var records [1]ForwardDatagram
	_, err = c.(*SharedDatagramCarrier).ReceivePackets(ctx, records[:])
	raw, proof := records[0].Data, &records[0]
	if err != nil {
		t.Fatal(err)
	}
	defer proof.Release()
	if !proof.matches(out, raw) || proof.matches(in, raw) || proof.matches(out, bytes.Clone(raw)) {
		t.Fatal("delivery proof did not bind the exact borrowed frame and direction")
	}
	otherPath, otherMode, otherRevision := out, out, out
	otherPath.Path = RelayB
	otherMode.service = true
	otherRevision.Delivery.Generation++
	for _, dst := range []PairBinding{otherPath, otherMode, otherRevision} {
		if proof.matches(dst, raw) {
			t.Fatal("delivery proof crossed a path, service or generation boundary")
		}
	}
	for _, change := range []string{"unchanged", "key", "pair"} {
		dst := out
		switch change {
		case "key":
			dst.Key[0] ^= 1
		case "pair":
			dst.Delivery.Pair[0]++
		}
		var allowed atomic.Bool
		dst.AdmitPacket = func(tunnelv1.PeerPacket) bool { return allowed.Load() }
		sink := recordingDatagrams{sent: make(chan []byte, 1)}
		writer, err := NewSharedDatagrams(ctx, sink)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		c, err := writer.Register(dst)
		if err != nil {
			t.Fatal(err)
		}
		send := func() error {
			return c.(*SharedDatagramCarrier).SendPacketsBefore(ctx, records[:], time.Now().Add(time.Second), nil)
		}
		if err := send(); err != ErrFrameDropped {
			t.Fatal(change, "bypassed destination admission", err)
		}
		allowed.Store(true)
		if err := send(); err != nil {
			t.Fatal(change, err)
		}
		select {
		case sent := <-sink.sent:
			id, got, err := tunnelv1.NewRelayDatagramAuth(dst.Key).Open(sent)
			if err != nil || id != dst.Delivery || !bytes.Equal(got, frame) || bytes.Equal(sent, wire) != (change == "unchanged") {
				t.Fatal(change, "forwarded wrong delivery envelope", err)
			}
		case <-ctx.Done():
			t.Fatal(change, "missing forwarded packet")
		}
	}
}

func TestPeerRelayEnvelopeStillRequiresEndpointAuthentication(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	e := &Endpoint{ctx: ctx, cancel: cancel, input: testInput(2), binding: testBinding(1), bindingActive: true}
	defer e.Close()
	p := new(path)
	e.paths[RelayA] = p
	out, in := sharedBinding(t, 1, RelayA)
	e.config.Role = in.Role
	key := [32]byte{4}
	verify := tunnelv1.NewPeerPacketAuth(key)
	owner := &SharedDatagrams{ctx: ctx, peers: make(map[[16]byte]*sharedPeer), lastGeneration: make(map[[16]byte]uint64)}
	carrier, err := owner.Register(in)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	auth := tunnelv1.NewRelayDatagramAuth(out.Key)
	var records [2]muxsession.OwnedDatagram
	for i, signingKey := range [][32]byte{out.Key, key} {
		b := out
		b.Key = signingKey
		raw := signedPacket(t, b, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1), Total: 1, Payload: []byte{byte(i)}})
		records[i].Data, err = auth.Seal(out.Delivery, raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	owner.admitRecords(records[:])
	var frames [2]ForwardDatagram
	if n, err := carrier.(*SharedDatagramCarrier).ReceivePackets(ctx, frames[:]); err != nil || n != 2 {
		t.Fatal("expected both delivery MACs to verify", n, err)
	}
	e.receiveTurn(RelayA, p, frames[:], carrierRevision{}, verify)
	if e.input.Depth() != 1 || p.relayReceived != 1 {
		t.Fatal("delivery key authorized an inner packet", e.input.Depth(), p.relayReceived)
	}
	got := e.popInput()
	defer got.release()
	if !bytes.Equal(got.data, []byte{1}) {
		t.Fatal("lost the independently authenticated packet")
	}
}

func TestPeerAdmissionRejectsDataBeforeSharedDatagramQueues(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	transport := admissionDatagrams{recordingDatagrams{make(chan []byte, 4)}, make(chan []byte, 4)}
	owner, err := NewSharedDatagrams(ctx, transport)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	a, b := sharedBinding(t, 1, RelayA)
	var active atomic.Bool
	b.AdmitPacket = func(p tunnelv1.PeerPacket) bool { return active.Load() || p.Kind != tunnelv1.PeerData }
	carrier, err := owner.Register(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := carrier.Send(ctx, signedFrame(t, b)); err != ErrFrameDropped {
		t.Fatal("prepared data entered the egress queue", err)
	}
	if queued, _, _ := owner.QueueStats(); queued != 0 || len(transport.sent) != 0 {
		t.Fatal("prepared data entered the egress queue")
	}
	frame := func(sequence uint64, probe bool) []byte {
		packet := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sender: a.Role, Path: a.Path, Sequence: sequence, Total: 1, Payload: []byte{7}}
		if probe {
			packet.Kind, packet.Total, packet.Payload = tunnelv1.PeerProbe, 16, make([]byte, 16)
		}
		return signedPacket(t, a, packet)
	}
	incoming := func(packet []byte) {
		t.Helper()
		wire, err := a.Delivery.Seal(tunnelv1.PeerDeliveryDatagram, a.Key, packet)
		if err != nil {
			t.Fatal(err)
		}
		transport.in <- wire
	}
	incoming(frame(1, false))
	probe := frame(2, true)
	incoming(probe)
	if got, err := carrier.Receive(ctx); err != nil || !bytes.Equal(got, probe) {
		t.Fatal("prepared data entered the input queue ahead of a probe", err)
	}
	active.Store(true)
	data := frame(3, false)
	incoming(data)
	if got, err := carrier.Receive(ctx); err != nil || !bytes.Equal(got, data) {
		t.Fatal("activation released data admitted while prepared", err)
	}
	if err := carrier.Send(ctx, signedFrame(t, b)); err != nil {
		t.Fatal("active output stayed fenced", err)
	}
}

func TestPeerStreamAuthorityPauseDropsPacketsWithoutRetiringFraming(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	serverTLS, clientTLS := peerTLS(t)
	left, right := sharedTLSPair(t, ctx, serverTLS, clientTLS)
	sender, err := NewSharedStreams(ctx, left)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := NewSharedStreams(ctx, right)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	a, b := sharedBinding(t, 1, RelayA)
	var active atomic.Bool
	b.AdmitPacket = func(packet tunnelv1.PeerPacket) bool { return active.Load() || packet.Kind != tunnelv1.PeerData }
	aPair, err := sender.Register(a)
	if err != nil {
		t.Fatal(err)
	}
	bPair, err := receiver.Register(b)
	if err != nil {
		t.Fatal(err)
	}
	out, in := aPair.Carrier(true), bPair.Carrier(false)
	frame := func(binding PairBinding, sequence uint64, probe bool) []byte {
		packet := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sender: binding.Role, Path: binding.Path, Sequence: sequence, Total: 1, Payload: []byte{7}}
		if probe {
			packet.Kind, packet.Total, packet.Payload = tunnelv1.PeerProbe, 16, make([]byte, 16)
		}
		return signedPacket(t, binding, packet)
	}
	check := func(source, destination Carrier, payload []byte) {
		t.Helper()
		if err := source.Send(ctx, payload); err != nil {
			t.Fatal(err)
		}
		if got, err := destination.Receive(ctx); err != nil || !bytes.Equal(got, payload) {
			t.Fatal("retained packet stream lost framing or released paused data", err)
		}
	}
	check(out, in, frame(a, 1, true))
	if err := out.Send(ctx, frame(a, 2, false)); err != nil {
		t.Fatal(err)
	}
	check(out, in, frame(a, 3, true))
	if err := in.Send(ctx, frame(b, 1, false)); err != ErrFrameDropped {
		t.Fatal("paused egress retired its stream", err)
	}
	check(in, out, frame(b, 2, true))
	active.Store(true)
	check(out, in, frame(a, 4, false))
	check(in, out, frame(b, 3, false))
}

func TestPeerAdmissionRejectsPreparedStreamIntroductionBeforeQueue(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	serverTLS, clientTLS := peerTLS(t)
	left, right := sharedTLSPair(t, ctx, serverTLS, clientTLS)
	owner, err := NewDispatchedSharedStreams(ctx, right)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	a, b := sharedBinding(t, 1, RelayA)
	var active atomic.Bool
	b.AdmitPacket = func(p tunnelv1.PeerPacket) bool { return active.Load() || p.Kind != tunnelv1.PeerData }
	pair, err := owner.Register(b)
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Close()
	introduce := func(frame []byte) {
		t.Helper()
		out, err := left.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		in, err := right.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); owner.AcceptIntroduction(ctx, in) }()
		header, err := a.Delivery.Header()
		if err == nil {
			_, err = out.Write(header[:])
		}
		if err == nil {
			wire, sealErr := a.Delivery.Seal(tunnelv1.PeerDeliveryStream, a.Key, frame)
			err = sealErr
			if err == nil {
				err = tunnelv1.WritePeerDeliveryFrame(out, wire, tunnelv1.PeerDeliveryStream, a.Key)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		awaitEndpointSignal(t, ctx, done)
	}
	introduce(signedFrame(t, a))
	active.Store(true)
	if len(pair.pending) != 0 || pair.active != nil {
		t.Fatal("prepared stream data gained authority after activation")
	}
	introduce(signedFrame(t, a))
	carrier, err := pair.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := carrier.Receive(ctx); err != nil || !bytes.Equal(got, signedFrame(t, a)) {
		t.Fatal("active stream admission failed", err)
	}
}
