package tunnel

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// the independently reviewed setup owner is composed later. this fixture supplies
// its optional method structurally, without importing or duplicating that owner.
type setupCapabilityFixture struct {
	muxsession.Session
	confirmed atomic.Int32
	rtt       muxsession.RTTSample
}

func (s *setupCapabilityFixture) RTT() muxsession.RTTSample { return s.rtt }

func (*setupCapabilityFixture) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
}
func (*setupCapabilityFixture) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 5678}
}
func (*setupCapabilityFixture) TLSConnectionState() tls.ConnectionState {
	return tls.ConnectionState{NegotiatedProtocol: muxsession.ALPN}
}
func (s *setupCapabilityFixture) ConfirmAuthentication(ctx context.Context) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	s.confirmed.Add(1)
	return nil
}

type datagramSetupCapabilityFixture struct{ *setupCapabilityFixture }

func (*datagramSetupCapabilityFixture) SupportsDatagrams() bool { return true }
func (*datagramSetupCapabilityFixture) SendDatagrams(ctx context.Context, packets [][]byte, _ muxsession.DatagramCheck) (int, error) {
	return len(packets), context.Cause(ctx)
}
func (*datagramSetupCapabilityFixture) ReceiveDatagrams(ctx context.Context, dst []muxsession.OwnedDatagram) (int, error) {
	dst[0] = muxsession.OwnedDatagram{Data: []byte("fixture packet")}
	return 1, context.Cause(ctx)
}

var (
	_ muxsession.Session                                        = (*setupCapabilityFixture)(nil)
	_ muxsession.AcceptedPeer                                   = (*setupCapabilityFixture)(nil)
	_ muxsession.RTTReporter                                    = (*setupCapabilityFixture)(nil)
	_ interface{ ConfirmAuthentication(context.Context) error } = (*setupCapabilityFixture)(nil)
	_ muxsession.Session                                        = (*datagramSetupCapabilityFixture)(nil)
	_ muxsession.AcceptedPeer                                   = (*datagramSetupCapabilityFixture)(nil)
	_ muxsession.DatagramSession                                = (*datagramSetupCapabilityFixture)(nil)
	_ interface{ ConfirmAuthentication(context.Context) error } = (*datagramSetupCapabilityFixture)(nil)
)

func TestServicePublisherTransportRetainsWholeOptionalCapabilitiesWithoutPromotion(t *testing.T) {
	for _, datagrams := range []bool{false, true} {
		t.Run(map[bool]string{false: "stream", true: "datagram"}[datagrams], func(t *testing.T) {
			_, server := newMemoryPair(t)
			fixture := &setupCapabilityFixture{Session: server, rtt: muxsession.RTTSample{
				Duration: 12 * time.Millisecond, ObservedAt: time.Now(),
			}}
			var original muxsession.Session = fixture
			if datagrams {
				original = &datagramSetupCapabilityFixture{fixture}
			}
			owner := &Session{transport: original, role: tunnelv1.Publisher, serviceConnection: &tunnelv1.ServicePublisherConnectionRef{}}
			borrowed, err := owner.BorrowServicePublisherTransport()
			if err != nil || borrowed != original {
				t.Fatal("borrowing wrapped or replaced the accepted transport", err)
			}
			reporter, ok := borrowed.(muxsession.RTTReporter)
			if !ok || reporter.RTT() != fixture.rtt || owner.RTT() != fixture.rtt {
				t.Fatal("borrowing lost the transport's RTT observation")
			}
			fixture.rtt = muxsession.RTTSample{}
			if reporter.RTT() != (muxsession.RTTSample{}) || owner.RTT() != (muxsession.RTTSample{}) {
				t.Fatal("borrowing cached an expired transport RTT")
			}
			accepted, ok := borrowed.(muxsession.AcceptedPeer)
			if !ok || accepted.LocalAddr().String() != fixture.LocalAddr().String() || accepted.RemoteAddr().String() != fixture.RemoteAddr().String() || accepted.TLSConnectionState().NegotiatedProtocol != muxsession.ALPN {
				t.Fatal("borrowing lost accepted peer identity")
			}
			setup, ok := borrowed.(interface{ ConfirmAuthentication(context.Context) error })
			if !ok || fixture.confirmed.Load() != 0 {
				t.Fatal("borrowing lost or prematurely invoked setup authentication")
			}
			packets, supports := borrowed.(muxsession.DatagramSession)
			if supports != datagrams {
				t.Fatal("borrowing changed conditional datagram capability")
			}
			if supports {
				if n, err := packets.SendDatagrams(t.Context(), [][]byte{[]byte("packet")}, nil); !packets.SupportsDatagrams() || n != 1 || err != nil {
					t.Fatal("borrowing lost complete datagram send capability")
				}
				var dst [1]muxsession.OwnedDatagram
				if n, err := packets.ReceiveDatagrams(t.Context(), dst[:]); err != nil || n != 1 || string(dst[0].Data) != "fixture packet" {
					t.Fatal("borrowing lost complete datagram receive capability", err)
				}
			}
			// only the credential owner invokes promotion. neither accepted TLS,
			// a publisher role marker, nor borrowing is an authentication result.
			if err := setup.ConfirmAuthentication(t.Context()); err != nil || fixture.confirmed.Load() != 1 {
				t.Fatal("accepted setup owner did not retain its lifecycle hook", err)
			}
		})
	}
}
