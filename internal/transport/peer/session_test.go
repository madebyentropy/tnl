package peer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

type sessionTestPair struct {
	packets    [2]*Endpoint
	slots      [2][2]*CarrierSlot
	transports [2]*SessionTransport
	sessions   [2]muxsession.Session
}

func newSessionPacketPair(t *testing.T, ctx context.Context) *sessionTestPair {
	return newSessionPacketPairConfig(t, ctx, nil)
}

func newSessionPacketPairConfig(t *testing.T, ctx context.Context, configure func(int, *Config)) *sessionTestPair {
	t.Helper()
	p := &sessionTestPair{}
	for side := range p.slots {
		for slot := range p.slots[side] {
			p.slots[side][slot] = NewCarrierSlot()
		}
	}
	p.install(t, RelayA)
	p.install(t, RelayB)
	for side := range p.packets {
		var err error
		config := Config{Key: [32]byte{7}, Role: uint8(side),
			Paths:         [2]Carrier{p.slots[side][0], p.slots[side][1]},
			ProbeInterval: 10 * time.Millisecond, PathTimeout: 100 * time.Millisecond}
		if configure != nil {
			configure(side, &config)
		}
		p.packets[side], err = New(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		p.transports[side] = NewSessionTransport(p.packets[side])
	}
	t.Cleanup(func() {
		for side := range p.sessions {
			if p.sessions[side] != nil {
				_ = p.sessions[side].Close()
			}
			_ = p.transports[side].Close()
			_ = p.packets[side].Close()
		}
	})
	return p
}

func newSessionTestPair(t *testing.T, ctx context.Context, streams int) *sessionTestPair {
	t.Helper()
	p := newSessionPacketPair(t, ctx)
	p.connect(t, ctx, streams)
	return p
}

func (p *sessionTestPair) connect(t *testing.T, ctx context.Context, streams int) [2]*quic.Conn {
	t.Helper()
	config, err := (muxsession.QUICResources{Streams: streams, ControlStreams: 1, ControlUniStreams: 1, ReceiveBytes: 8 << 20}).QUICConfig()
	if err != nil {
		t.Fatal(err)
	}
	return p.connectConfig(t, ctx, config)
}

func (p *sessionTestPair) connectConfig(t *testing.T, ctx context.Context, config *quic.Config) [2]*quic.Conn {
	t.Helper()
	serverTLS, trust := peerTLS(t)
	listener, err := p.transports[1].Listen(serverTLS, config)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	setup, stop := context.WithCancel(ctx)
	var connections [2]*quic.Conn
	p.sessions[0], connections[0], err = p.transports[0].Dial(setup, trust, config)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	p.sessions[1], connections[1], err = listener.Accept(setup)
	stop()
	if err != nil {
		t.Fatal(err)
	}
	return connections
}

func (p *sessionTestPair) install(t *testing.T, slot int) {
	t.Helper()
	left, right := memoryPair()
	for side, carrier := range [2]Carrier{left, right} {
		if err := p.slots[side][slot].Install(carrier); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPeerSessionSharesStreamsThroughCarrierLossAndRepair(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const count = 96
	p := newSessionTestPair(t, ctx, count)
	var streams [count][2]muxsession.Stream
	check := func(index int, message string) {
		t.Helper()
		for side := range 2 {
			if _, err := io.WriteString(streams[index][side], message); err != nil {
				t.Fatal(index, side, err)
			}
			got := make([]byte, len(message))
			if _, err := io.ReadFull(streams[index][1-side], got); err != nil || string(got) != message {
				t.Fatal("carrier change lost stream data", index, side, string(got), err)
			}
		}
	}
	for index := range count {
		var err error
		streams[index][0], err = p.sessions[0].OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := streams[index][0].Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		streams[index][1], err = p.sessions[1].AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var introduction [1]byte
		if _, err := io.ReadFull(streams[index][1], introduction[:]); err != nil {
			t.Fatal(err)
		}
		check(index, "before failure")
	}
	// closing the first stream cannot retire the shared session.
	for _, stream := range streams[0] {
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for side := range 2 {
		if err := p.slots[side][RelayA].Install(nil); err != nil {
			t.Fatal(err)
		}
	}
	awaitPath(t, ctx, p.packets[0], p.packets[1], RelayB)
	for index := 1; index < count; index++ {
		check(index, "same stream through B")
	}
	p.install(t, RelayA)
	for side := range 2 {
		if err := p.slots[side][RelayB].Install(nil); err != nil {
			t.Fatal(err)
		}
	}
	awaitPath(t, ctx, p.packets[0], p.packets[1], RelayA)
	for index := 1; index < count; index++ {
		check(index, "same stream through repaired A")
	}
	if err := streams[1][0].CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var extra [1]byte
	if n, err := streams[1][1].Read(extra[:]); n != 0 || err != io.EOF {
		t.Fatal("half-close was lost", n, err)
	}
	if _, err := io.WriteString(streams[1][1], "final bytes"); err != nil {
		t.Fatal(err)
	}
	if err := streams[1][1].CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(streams[1][0])
	if err != nil || string(got) != "final bytes" {
		t.Fatal("half-close lost reverse final bytes", string(got), err)
	}
}

func TestPeerSessionSetupRequiresTrustAndExplicitConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p := newSessionPacketPair(t, ctx)
	for _, options := range []struct {
		trust  *tls.Config
		config bool
	}{{nil, true}, {&tls.Config{}, false}} {
		config, err := (muxsession.QUICResources{Streams: 1, ReceiveBytes: 1 << 20}).QUICConfig()
		if err != nil {
			t.Fatal(err)
		}
		if !options.config {
			config = nil
		}
		if _, _, err := p.transports[0].Dial(ctx, options.trust, config); !errors.Is(err, ErrConfiguration) {
			t.Fatal("accepted incomplete peer setup", err)
		}
		if _, err := p.transports[0].Listen(options.trust, config); !errors.Is(err, ErrConfiguration) {
			t.Fatal("accepted incomplete peer listener", err)
		}
	}
	config, err := (muxsession.QUICResources{Streams: 1, ReceiveBytes: 1 << 20}).QUICConfig()
	if err != nil {
		t.Fatal(err)
	}
	_, trust := peerTLS(t)
	trust.InsecureSkipVerify = true
	for _, invalid := range []*tls.Config{{}, trust} {
		if _, _, err := p.transports[0].Dial(ctx, invalid, config); !errors.Is(err, ErrConfiguration) {
			t.Fatal("peer setup omitted hostname verification", err)
		}
	}
}

func TestPeerSessionRejectsUntrustedPublisher(t *testing.T) {
	for _, failure := range []string{"root", "hostname"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p := newSessionPacketPair(t, ctx)
			serverTLS, trust := peerTLS(t)
			if failure == "root" {
				trust.RootCAs = x509.NewCertPool()
			} else {
				trust.ServerName = "another.publisher.test"
			}
			config, err := (muxsession.QUICResources{Streams: 1, ReceiveBytes: 1 << 20}).QUICConfig()
			if err != nil {
				t.Fatal(err)
			}
			listener, err := p.transports[1].Listen(serverTLS, config)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			session, connection, err := p.transports[0].Dial(ctx, trust, config)
			var verification *tls.CertificateVerificationError
			if session != nil || connection != nil || !errors.As(err, &verification) {
				t.Fatal("untrusted publisher established a peer session", session, connection, err)
			}
		})
	}
}

func TestPeerSessionSetupCancellationDoesNotRetireAcceptedSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p := newSessionTestPair(t, ctx, 1)
	// the fixture cancels setup and closes acceptance before returning.
	// application streams still belong to the separately supplied packet owner.
	stream, err := p.sessions[0].OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := io.WriteString(stream, "after setup"); err != nil {
		t.Fatal(err)
	}
	received, err := p.sessions[1].AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer received.Close()
	var got [11]byte
	if _, err := io.ReadFull(received, got[:]); err != nil || string(got[:]) != "after setup" {
		t.Fatal("setup cancellation retired accepted delivery", string(got[:]), err)
	}
}

type idleCloseCarrier struct {
	Carrier
	closing atomic.Bool
	delay   time.Duration
}

func (c *idleCloseCarrier) Send(ctx context.Context, b []byte) error {
	if c.closing.Load() {
		select {
		case <-time.After(c.delay):
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	return c.Carrier.Send(ctx, b)
}

func TestPeerIdleCloseHandsOffFinalPacketWithinBudget(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(map[bool]string{false: "delayed", true: "blocked"}[blocked], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				p := newSessionPacketPair(t, ctx)
				left, right := memoryPair()
				sender := &idleCloseCarrier{Carrier: left, delay: time.Millisecond}
				if blocked {
					sender.delay = time.Second
				}
				for side, carrier := range []Carrier{sender, right} {
					if err := p.slots[side][RelayB].Install(nil); err != nil {
						t.Fatal(err)
					}
					if err := p.slots[side][RelayA].Install(carrier); err != nil {
						t.Fatal(err)
					}
				}
				p.connect(t, ctx, 1)
				synctest.Wait()
				sender.closing.Store(true)
				started := time.Now()
				const budget = 5 * time.Millisecond
				if err := p.transports[0].CloseIdleSession(p.sessions[0], started.Add(budget)); err != nil {
					t.Fatal(err)
				}
				elapsed := time.Since(started)
				if err := p.packets[0].Close(); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if blocked {
					if elapsed != budget {
						t.Fatal("blocked close did not respect the drain deadline", elapsed)
					}
					return
				}
				var remote *quic.ApplicationError
				if err := p.sessions[1].Err(); !errors.As(err, &remote) || !remote.Remote || remote.ErrorCode != 0 {
					t.Fatal("peer missed normal QUIC shutdown", err)
				}
			})
		})
	}
}

func TestPeerSessionIdleDeliveryKeepsRetainedStreamButLossStillExpires(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "healthy", true: "delivery lost"}[lost], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				p := newSessionPacketPair(t, ctx)
				config, err := (muxsession.QUICResources{Streams: 1, ControlStreams: 1, ReceiveBytes: 1 << 20}).QUICConfig()
				if err != nil {
					t.Fatal(err)
				}
				config.MaxIdleTimeout = time.Second
				p.connectConfig(t, ctx, config)
				stream, err := p.sessions[0].OpenStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer stream.Close()
				if _, err := stream.Write([]byte{7}); err != nil {
					t.Fatal(err)
				}
				incoming, err := p.sessions[1].AcceptStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer incoming.Close()
				var got [1]byte
				if _, err := io.ReadFull(incoming, got[:]); err != nil || got[0] != 7 {
					t.Fatal("initial stream delivery", got, err)
				}
				if lost {
					for _, slots := range p.slots {
						for _, slot := range slots {
							if err := slot.Install(nil); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				time.Sleep(2 * config.MaxIdleTimeout)
				for _, endpoint := range p.packets {
					if endpoint.PathHealthy(RelayA) != !lost || endpoint.PathHealthy(RelayB) != !lost {
						t.Fatal("packet-path probe health did not match delivery", lost)
					}
				}
				for _, session := range p.sessions {
					if lost {
						var idle *quic.IdleTimeoutError
						if !errors.As(session.Err(), &idle) {
							t.Fatal("delivery loss did not retain the idle deadline", session.Err())
						}
					} else if err := session.Err(); err != nil {
						t.Fatal("healthy idle packet delivery lost its retained QUIC session", err)
					}
				}
				if !lost {
					if _, err := stream.Write([]byte{9}); err != nil {
						t.Fatal("idle replaced the original stream", err)
					}
					if _, err := io.ReadFull(incoming, got[:]); err != nil || got[0] != 9 {
						t.Fatal("idle lost the original stream's next bytes", got, err)
					}
				}
				if config.KeepAlivePeriod != 0 || config.MaxIdleTimeout != time.Second {
					t.Fatal("session setup mutated caller keepalive or idle deadline", config)
				}
			})
		})
	}
}

func TestPeerSessionConfigDoesNotMutateCallerTrustOrLimits(t *testing.T) {
	serverTLS, trust := peerTLS(t)
	for _, source := range []*tls.Config{serverTLS, trust} {
		source.NextProtos = []string{"application-owned"}
		selected, err := sessionTLS(source)
		if err != nil {
			t.Fatal(err)
		}
		if selected == source || len(source.NextProtos) != 1 || source.NextProtos[0] != "application-owned" ||
			len(selected.NextProtos) != 1 || selected.NextProtos[0] != muxsession.ALPN ||
			selected.MinVersion != tls.VersionTLS13 || len(selected.CurvePreferences) != 1 || selected.CurvePreferences[0] != tls.X25519MLKEM768 ||
			selected.RootCAs != source.RootCAs || selected.ServerName != source.ServerName {
			t.Fatal("peer setup changed caller trust or weakened its TLS policy")
		}
	}
	source, err := (muxsession.QUICResources{Streams: 72, ControlStreams: 1, ControlUniStreams: 2, ReceiveBytes: 8 << 20}).QUICConfig()
	if err != nil {
		t.Fatal(err)
	}
	source.Allow0RTT = true
	source.InitialPacketSize = 1400
	e := new(Endpoint)
	selected := e.sessionQUICConfig(source)
	if selected == source || !source.Allow0RTT || source.DisablePathMTUDiscovery || source.InitialPacketSize != 1400 ||
		selected.Allow0RTT || !selected.DisablePathMTUDiscovery || selected.InitialPacketSize != tunnelv1.MaxPeerPacketBytes ||
		source.KeepAlivePeriod != 0 || selected.KeepAlivePeriod != peerKeepAlivePeriod ||
		selected.MaxIncomingStreams != source.MaxIncomingStreams || selected.MaxIncomingUniStreams != source.MaxIncomingUniStreams ||
		selected.MaxConnectionReceiveWindow != source.MaxConnectionReceiveWindow || selected.MaxStreamReceiveWindow != source.MaxStreamReceiveWindow {
		t.Fatal("peer setup changed caller limits or enabled early data", selected)
	}
	source.KeepAlivePeriod = time.Second
	if selected := e.sessionQUICConfig(source); selected.KeepAlivePeriod != source.KeepAlivePeriod {
		t.Fatal("peer setup replaced an explicit keepalive period", selected)
	}
}
