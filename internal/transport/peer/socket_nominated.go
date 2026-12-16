//go:build !js || !wasm

package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// pion owns nomination, STUN and consent for the lifetime of this view. once
// it selects a pair the mux can deliver authenticated application packets to
// the endpoint without copying them through a second candidate reader and
// pion's application buffer. the view shares the agent's input budget.
type nominatedSocket struct {
	conn   *icePacketConn
	remote netip.AddrPort
	open   func([]byte) ([]byte, bool)
}

func (m *socketICEMux) nominate(ufrag string, addr net.Addr, consent func() bool, open func([]byte) ([]byte, bool)) (*nominatedSocket, error) {
	remote, ok := iceRemote(addr)
	if !ok || !validConnectivityIP(remote.Addr()) || consent == nil || !consent() || open == nil {
		return nil, ErrConfiguration
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.conns[ufrag]
	if m.closed || s == nil || s.direct != nil {
		return nil, net.ErrClosed
	}
	c := s.remotes[remote]
	if c == nil || c.closed || c.acceptPacket == nil {
		return nil, ErrConfiguration
	}
	reader := newICEPacketConn(m, ufrag, nil)
	// only a nominated reader can hold a full QUIC input window. candidate
	// checks still count against that same budget and retain their smaller cap.
	reader.queue = make([]*iceDatagram, 0, packetInput)
	reader.session, reader.consent = s, consent
	s.direct = &nominatedSocket{conn: reader, remote: remote, open: open}
	return s.direct, nil
}

func (d *nominatedSocket) Close() error { return d.conn.Close() }

func (d *nominatedSocket) Receive(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := interruptOnCancel(ctx, d.Close)
	defer stop()
	b := make([]byte, iceSocketPacketBytes)
	n, _, err := d.conn.ReadFromAddrPort(b)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return b[:n:n], err
}

func (d *nominatedSocket) Send(ctx context.Context, b []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := interruptOnCancel(ctx, d.Close)
	defer stop()
	until, _ := ctx.Deadline()
	err := d.write(b, until)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (d *nominatedSocket) write(b []byte, until time.Time) error {
	if len(b) == 0 || len(b) > iceSocketPacketBytes || b[0]&0xc0 != 0 {
		return ErrConfiguration
	}
	n, err := d.conn.writeUntil(b, d.remote, until)
	return directWriteResult(len(b), n, err)
}

func directWriteResult(size, n int, err error) error {
	if err == nil && n != size {
		return io.ErrShortWrite
	}
	// a smaller datagram can still work. do not hide a different or joined
	// socket failure behind the recoverable size error.
	if n == 0 && size > tunnelv1.MaxConnectorPeerDirectBytes {
		for cause := err; cause != nil; cause = errors.Unwrap(cause) {
			if cause == syscall.EMSGSIZE {
				return ErrFrameDropped
			}
		}
	}
	return err
}
