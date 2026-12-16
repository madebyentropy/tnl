//go:build tnlquicownership

package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

type trackedPacket struct {
	packetStorage
	data        []byte
	outstanding *atomic.Int64
}

func (p *trackedPacket) Release() {
	clear(p.data)
	p.packetStorage.Release()
	p.outstanding.Add(-1)
}

func TestPacketHandoffReleasesAfterDecryptionAndClose(t *testing.T) {
	if !*packetHandoffTrial {
		t.Skip("requires owned reads")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var outstanding, handed [2]atomic.Int64
	t.Cleanup(func() {
		for i := range outstanding {
			if outstanding[i].Load() != 0 || handed[i].Load() < 100 {
				t.Errorf("side %d: %d outstanding of %d packets", i, outstanding[i].Load(), handed[i].Load())
			}
		}
	})
	p := newSessionPacketPair(t, ctx)
	for side, tr := range p.transports {
		read := tr.transport.ReadOwnedPackets
		tr.transport.ReadOwnedPackets = func(dst []quic.OwnedPacket) (int, error) {
			n, err := read(dst)
			outstanding[side].Add(int64(n))
			handed[side].Add(int64(n))
			for i := range n {
				dst[i].Owner = &trackedPacket{dst[i].Owner, dst[i].Data, &outstanding[side]}
			}
			return n, err
		}
	}
	p.connect(t, ctx, 1)
	a, err := p.sessions[0].OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	b, err := p.sessions[1].AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(b, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	for side := range 2 {
		want := bytes.Repeat([]byte{byte(side), 0x41, 0x42, 0x43}, 32<<10)
		if _, err := a.Write(want); err != nil {
			t.Fatal(err)
		}
		if err := a.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(b)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("lost stream data or EOF", side, len(got), err)
		}
		a, b = b, a
	}
}

func TestPacketHandoffRetainsOnlyCurrentOwners(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	slot := NewCarrierSlot()
	defer slot.Close()
	e := &Endpoint{ctx: ctx, input: testInput(6), bindingActive: true, bindingEpoch: 2,
		config: Config{Direct: slot, PathTimeout: time.Minute}}
	e.read.changed = make(chan struct{})
	old, oldRemote := memoryPair()
	defer oldRemote.Close()
	if err := slot.Install(old); err != nil {
		t.Fatal(err)
	}
	stale := slot.Generation()
	direct, remote := memoryPair()
	defer remote.Close()
	checks := 0
	if err := slot.install(direct, func() bool {
		checks++
		switch checks {
		case 2:
			return false
		case 3:
			_ = e.SetReadDeadline(time.Now())
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	rev := slot.Generation()
	e.paths[Direct] = &path{carrier: slot, revision: rev, alive: true, ack: time.Now()}
	transport := NewSessionTransport(e)
	if (transport.transport.ReadOwnedPackets != nil) != *packetHandoffTrial {
		t.Fatal("unexpected transport opt-in")
	}
	var storage [6]countedPacket
	input := [6]queuedPacket{
		{epoch: 2, revision: stale},
		{epoch: 1},
		{epoch: 2},
		{epoch: 2, direct: true, revision: rev},
		{epoch: 2, direct: true, revision: rev},
		{epoch: 2, direct: true, revision: rev},
	}
	for i := range input {
		storage[i].data = make([]byte, 1, 16)
		storage[i].data[0] = byte(i)
		input[i].data, input[i].buffer = storage[i].data, &storage[i]
	}
	e.input.Push(input[:])
	var dst [directBurst]quic.OwnedPacket
	n, err := transport.readOwnedPackets(dst[:])
	if n != 2 || err != nil || checks != 3 || e.input.Depth() != 0 {
		t.Fatal("wrong committed prefix", n, err, checks)
	}
	for i, j := range []int{2, 3} {
		p := dst[i]
		if p.RemoteAddr != transport.remote || p.Owner != &storage[j] || storage[j].releases != 0 ||
			len(p.Data) != 1 || cap(p.Data) != 1 || &p.Data[0] != &storage[j].data[0] || p.Data[0] != byte(j) {
			t.Fatal("wrong storage or lifetime", i)
		}
		p.Owner.Release()
	}
	for i := range storage {
		if storage[i].releases != 1 {
			t.Fatal("wrong release count", i, storage[i].releases)
		}
	}
}

func TestPacketHandoffCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	slot := NewCarrierSlot()
	defer slot.Close()
	e := &Endpoint{ctx: ctx, input: testInput(3), bindingActive: true, bindingEpoch: 2,
		config: Config{Direct: slot, PathTimeout: time.Minute}}
	e.read.changed = make(chan struct{})
	direct, remote := memoryPair()
	defer remote.Close()
	checks := 0
	if err := slot.install(direct, func() bool {
		checks++
		if checks == 2 {
			cancel()
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	rev := slot.Generation()
	e.paths[Direct] = &path{carrier: slot, revision: rev, alive: true, ack: time.Now()}
	tr := NewSessionTransport(e)
	var storage [3]countedPacket
	var input [3]queuedPacket
	for i := range input {
		storage[i].data = []byte{byte(i + 1)}
		input[i] = queuedPacket{epoch: 2, direct: true, revision: rev, data: storage[i].data, buffer: &storage[i]}
	}
	e.input.Push(input[:])
	var dst [3]quic.OwnedPacket
	n, err := tr.readOwnedPackets(dst[:])
	if n != 1 || err != nil || checks != 2 || e.input.Depth() != 0 || dst[0].Owner != &storage[0] || dst[0].Data[0] != 1 ||
		dst[1].Owner != nil || dst[2].Owner != nil || storage[0].releases != 0 || storage[1].releases != 1 || storage[2].releases != 1 {
		t.Fatal("wrong committed prefix or rejected suffix", n, err, checks, storage)
	}
	dst[0].Owner.Release()
	if n, err := tr.readOwnedPackets(dst[:]); n != 0 || !errors.Is(err, net.ErrClosed) || storage[0].releases != 1 {
		t.Fatal("lost cancellation after returning the prefix", n, err)
	}
}
