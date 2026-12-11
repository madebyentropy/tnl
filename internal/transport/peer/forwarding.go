package peer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

// ForwardingOptions supplies an already-admitted public visitor's transport.
// the owner retains admission, capacity, target access, and serving deadlines.
type ForwardingOptions struct {
	TLS            *tls.Config
	Socket         *Socket
	RelayAddresses [2]string
	PathSelection  pathselection.Mode
	Connectivity   ConnectivityOptions
	Direct         bool
	Server         bool
	EndRelay       func(context.Context) error
}

// ForwardingConn retains one visitor stream while packet delivery changes.
// bootstrap TLS authenticates the publisher and exports an endpoint-only packet
// key. the existing admitted relay stream remains the fallback carrier.
type ForwardingConn struct {
	outer                       net.Conn
	options                     ForwardingOptions
	ctx                         context.Context
	cancel                      context.CancelFunc
	mu                          sync.Mutex
	started, closed             bool
	handshakeDone               chan struct{}
	stream                      muxsession.Stream
	finish                      muxsession.Stream
	deliveryDone                chan struct{}
	deliveryOnce                sync.Once
	finishDone                  chan struct{}
	finishErr                   error
	readMu                      sync.Mutex
	writeMu                     sync.Mutex
	session                     muxsession.Session
	packets                     *Endpoint
	transport                   *SessionTransport
	workerErr                   error
	readDeadline, writeDeadline time.Time
	workers                     sync.WaitGroup
	stopConnectivity            context.CancelFunc
	connectivityDone            chan struct{}
	once                        sync.Once
	closeErr                    error
	relayOnce                   sync.Once
	relayErr                    error
	relay                       *forwardingRelayConn
	relayGraceful               bool
	writeClosed                 bool
	writeCloseOnce              sync.Once
	writeCloseErr               error
}

func NewForwardingConn(parent context.Context, outer net.Conn, options ForwardingOptions) *ForwardingConn {
	ctx, cancel := context.WithCancel(parent)
	return &ForwardingConn{outer: outer, options: options, ctx: ctx, cancel: cancel, handshakeDone: make(chan struct{}),
		deliveryDone: make(chan struct{}), finishDone: make(chan struct{})}
}

// Handshake must finish before application I/O. setup cancellation interrupts
// only setup; successful delivery belongs to the separately supplied parent.
func (c *ForwardingConn) Handshake(setup context.Context) (result error) {
	c.mu.Lock()
	if c.closed || c.started || c.outer == nil || c.options.TLS == nil {
		c.mu.Unlock()
		return ErrConfiguration
	}
	c.started = true
	c.mu.Unlock()
	defer close(c.handshakeDone)
	ctx, cancel := context.WithCancel(setup)
	done := make(chan struct{})
	stop := context.AfterFunc(c.ctx, func() { cancel(); close(done) })
	defer func() {
		cancel()
		if !stop() {
			<-done
		}
	}()
	until, ok := ctx.Deadline()
	if !ok {
		return ErrConfiguration
	}
	if err := c.outer.SetDeadline(until); err != nil {
		return err
	}
	interrupted := make(chan struct{})
	stopSetup := context.AfterFunc(ctx, func() {
		_ = c.outer.SetDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stopSetup() {
			<-interrupted
		}
		result = errors.Join(result, context.Cause(ctx))
		if result == nil {
			c.mu.Lock()
			result = errors.Join(c.outer.SetReadDeadline(c.readDeadline), c.outer.SetWriteDeadline(c.writeDeadline))
			c.mu.Unlock()
		}
	}()

	trust := tlspolicy.RequirePostQuantum(c.options.TLS)
	trust.NextProtos = []string{tunnelv1.ServicePeerALPN}
	var bootstrap *tls.Conn
	if c.options.Server {
		bootstrap = tls.Server(c.outer, trust)
	} else {
		bootstrap = tls.Client(c.outer, trust)
	}
	if err := bootstrap.HandshakeContext(ctx); err != nil {
		return err
	}
	state := bootstrap.ConnectionState()
	if state.NegotiatedProtocol != tunnelv1.ServicePeerALPN {
		return ErrConfiguration
	}
	key, err := state.ExportKeyingMaterial("tnl-service-peer-packets-v1", nil, 32)
	if err != nil {
		return err
	}
	var params tunnelv1.ServicePeerParameters
	if c.options.Server {
		params = tunnelv1.ServicePeerParameters{ProtocolVersion: tunnelv1.Version, Direct: c.options.Direct && c.options.Socket != nil && !c.options.Connectivity.DisableDirect}
		params.PairID, err = opaqueid.New(tunnelv1.IngressPeerPrefix)
		if err != nil {
			return err
		}
		var delivery [16]byte
		if _, err := rand.Read(delivery[:]); err != nil {
			return err
		}
		params.DeliveryID = base64.RawURLEncoding.EncodeToString(delivery[:])
		if err := tunnelv1.WriteServicePeerParameters(bootstrap, params); err != nil {
			return err
		}
	} else {
		params, err = tunnelv1.ReadServicePeerParameters(bootstrap)
		if err != nil || params.Direct && (!c.options.Direct || c.options.Socket == nil || c.options.Connectivity.DisableDirect) {
			return errors.Join(err, ErrConfiguration)
		}
	}
	binding := BindingRevision{PairID: params.PairID, Generation: 1}
	var direct *CarrierSlot
	if params.Direct {
		direct = NewCarrierSlot()
	}
	c.relay = &forwardingRelayConn{Conn: bootstrap, close: c.closeRelay}
	packets, err := New(c.ctx, Config{Key: [32]byte(key), Role: forwardingRole(c.options.Server),
		Binding: binding, Paths: [2]Carrier{&StreamCarrier{Conn: c.relay}, NewCarrierSlot()},
		Direct: direct, PathSelection: c.options.PathSelection})
	if err != nil {
		return err
	}
	c.packets = packets
	c.transport = NewSessionTransport(packets)
	config := &quic.Config{HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 45 * time.Second,
		InitialPacketSize: tunnelv1.MaxPeerPacketBytes, DisablePathMTUDiscovery: true,
		KeepAlivePeriod: 10 * time.Second, MaxIncomingStreams: 2, MaxIncomingUniStreams: 1,
		InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 256 << 10,
		InitialConnectionReceiveWindow: 128 << 10, MaxConnectionReceiveWindow: 512 << 10}
	var connection *quic.Conn
	if c.options.Server {
		listener, err := c.transport.Listen(trust, config)
		if err != nil {
			return err
		}
		c.session, connection, err = listener.Accept(ctx)
		closeErr := listener.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
	} else {
		c.session, connection, err = c.transport.Dial(ctx, trust, config)
		if err != nil {
			return err
		}
	}
	c.workers.Go(func() {
		<-c.ctx.Done()
		_ = connection.CloseWithError(0, "")
	})
	if params.Direct {
		connectivity := NewConnectivity(c.options.Socket, connection, packets, !c.options.Server, c.options.Connectivity, nil)
		connectivity.SetBinding(ConnectivityBinding{Revision: binding, DeliveryID: params.DeliveryID, RelayAddresses: c.options.RelayAddresses})
		life, stop := context.WithCancel(c.ctx)
		c.stopConnectivity, c.connectivityDone = stop, make(chan struct{})
		c.workers.Go(func() {
			defer close(c.connectivityDone)
			err := connectivity.Serve(life)
			if err != nil && !muxsession.NormalSessionCloseOnly(err) && !failure.Only(err, context.Cause(life)) {
				c.mu.Lock()
				c.workerErr = errors.Join(c.workerErr, fmt.Errorf("public peer connectivity: %w", err))
				c.mu.Unlock()
				_ = connection.CloseWithError(1, "peer connectivity failed")
			}
		})
	}
	open := func() (muxsession.Stream, error) {
		var stream muxsession.Stream
		var err error
		if c.options.Server {
			stream, err = c.session.AcceptStream(ctx)
			if err == nil {
				err = stream.SetReadDeadline(until)
			}
			if err == nil {
				err = tunnelv1.ReadServicePeerReady(stream)
			}
		} else {
			stream, err = c.session.OpenStream(ctx)
			if err == nil {
				err = stream.SetWriteDeadline(until)
			}
			if err == nil {
				err = tunnelv1.WriteServicePeerReady(stream)
			}
		}
		if err != nil && stream != nil {
			err = errors.Join(err, stream.Close())
		}
		return stream, err
	}
	stream, err := open()
	if err != nil {
		return err
	}
	finish, err := open()
	if err != nil {
		return errors.Join(err, stream.Close())
	}
	c.mu.Lock()
	c.stream, c.finish = stream, finish
	err = errors.Join(stream.SetReadDeadline(c.readDeadline), stream.SetWriteDeadline(c.writeDeadline), finish.SetDeadline(time.Time{}))
	c.mu.Unlock()
	if err == nil && !c.options.Server {
		c.workers.Go(func() {
			defer close(c.finishDone)
			c.finishErr = c.acknowledgeDelivery()
		})
	}
	return err
}

func forwardingRole(server bool) uint8 {
	if server {
		return 1
	}
	return 0
}

func (c *ForwardingConn) current() muxsession.Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stream
}

func (c *ForwardingConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if stream := c.current(); stream != nil {
		n, err := stream.Read(b)
		if err == io.EOF {
			c.deliveryOnce.Do(func() { close(c.deliveryDone) })
		}
		return n, err
	}
	return 0, net.ErrClosed
}
func (c *ForwardingConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	closed := c.closed || c.writeClosed
	c.mu.Unlock()
	if closed {
		return 0, io.ErrClosedPipe
	}
	if stream := c.current(); stream != nil {
		return stream.Write(b)
	}
	return 0, net.ErrClosed
}
func (c *ForwardingConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.writeCloseOnce.Do(func() {
		c.mu.Lock()
		c.writeClosed = true
		stream := c.stream
		c.mu.Unlock()
		if stream == nil {
			c.writeCloseErr = net.ErrClosed
		} else {
			c.writeCloseErr = stream.CloseWrite()
		}
	})
	return c.writeCloseErr
}
func (c *ForwardingConn) LocalAddr() net.Addr  { return c.outer.LocalAddr() }
func (c *ForwardingConn) RemoteAddr() net.Addr { return c.outer.RemoteAddr() }
func (c *ForwardingConn) SetDeadline(until time.Time) error {
	return errors.Join(c.SetReadDeadline(until), c.SetWriteDeadline(until))
}
func (c *ForwardingConn) SetReadDeadline(until time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = until
	if c.stream != nil {
		return c.stream.SetReadDeadline(until)
	}
	return c.outer.SetReadDeadline(until)
}
func (c *ForwardingConn) SetWriteDeadline(until time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = until
	if c.stream != nil {
		return c.stream.SetWriteDeadline(until)
	}
	return c.outer.SetWriteDeadline(until)
}

func (c *ForwardingConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		started := c.started
		c.mu.Unlock()
		if started {
			select {
			case <-c.handshakeDone:
			default:
				// an entered bootstrap must join before resource cleanup.
				c.cancel()
				c.closeErr = c.outer.Close()
			}
			<-c.handshakeDone
		}
		if c.stream != nil && c.ctx.Err() == nil {
			drain, cancel := context.WithTimeout(c.ctx, time.Second)
			err := c.finishDelivery(drain)
			c.closeErr = errors.Join(c.closeErr, forwardingCleanup("stream delivery", err))
			c.mu.Lock()
			c.relayGraceful = err == nil
			c.mu.Unlock()
			cancel()
		}
		if c.stopConnectivity != nil {
			// finish application delivery first, then retire ICE. otherwise the
			// connection-close packet can be queued to a just-retired direct
			// carrier. the retained relay delivers that final control packet.
			c.stopConnectivity()
			<-c.connectivityDone
		}
		if c.session != nil {
			c.closeErr = errors.Join(c.closeErr, forwardingCleanup("inner connection", c.session.Close()))
		}
		if c.packets != nil && c.ctx.Err() == nil {
			flush, cancel := context.WithTimeout(c.ctx, time.Second)
			c.closeErr = errors.Join(c.closeErr, forwardingCleanup("queued packets", c.packets.flush(flush)))
			cancel()
		}
		c.cancel()
		if c.packets != nil {
			c.closeErr = errors.Join(c.closeErr, forwardingCleanup("packet carriers", c.packets.Close()))
		}
		if c.transport != nil {
			c.closeErr = errors.Join(c.closeErr, forwardingCleanup("packet transport", c.transport.Close()))
		}
		c.closeErr = errors.Join(c.closeErr, forwardingCleanup("relay carrier", c.closeRelay()))
		c.readMu.Lock()
		c.readMu.Unlock()
		c.writeMu.Lock()
		c.writeMu.Unlock()
		c.workers.Wait()
		if c.finishErr != nil && !muxsession.NormalSessionCloseOnly(c.finishErr) && !failure.Only(c.finishErr, context.Cause(c.ctx)) {
			c.closeErr = errors.Join(c.closeErr, forwardingCleanup("delivery acknowledgment", c.finishErr))
		}
		c.mu.Lock()
		c.closeErr = errors.Join(c.closeErr, c.workerErr)
		c.mu.Unlock()
	})
	return c.closeErr
}

// QUIC Close only queues FIN. the publisher signals full close separately from
// half-close; ingress acknowledges only after consuming every publisher byte.
// visitor TLS close-notify need not close the visitor's underlying TCP socket.
func (c *ForwardingConn) finishDelivery(ctx context.Context) (result error) {
	join := interruptDelivery(ctx, c.stream, c.finish)
	defer func() { result = errors.Join(result, join()) }()
	until, _ := ctx.Deadline()
	if err := c.stream.SetWriteDeadline(time.Now()); err != nil {
		return err
	}
	if err := c.CloseWrite(); err != nil {
		return err
	}
	if c.options.Server {
		if err := c.finish.CloseWrite(); err != nil {
			return err
		}
		return c.readDeliveryEnd(ctx)
	}
	if err := c.stream.SetReadDeadline(until); err != nil {
		return err
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if _, err := io.Copy(io.Discard, c.stream); err != nil {
		if muxsession.NormalSessionCloseOnly(err) {
			return nil
		}
		return err
	}
	c.deliveryOnce.Do(func() { close(c.deliveryDone) })
	select {
	case <-c.finishDone:
		return c.finishErr
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (c *ForwardingConn) readDeliveryEnd(ctx context.Context) error {
	until, _ := ctx.Deadline()
	if err := c.finish.SetReadDeadline(until); err != nil {
		return err
	}
	var extra [1]byte
	n, err := c.finish.Read(extra[:])
	if n == 0 && (err == io.EOF || muxsession.NormalSessionCloseOnly(err)) {
		return nil
	}
	if err == nil {
		return ErrConfiguration
	}
	return err
}

func (c *ForwardingConn) acknowledgeDelivery() error {
	if err := c.readDeliveryEnd(c.ctx); err != nil {
		return err
	}
	select {
	case <-c.deliveryDone:
		return c.finish.CloseWrite()
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	}
}

// the relay carrier has an explicit outer end frame. do not let tls.Close close
// its borrowed stream before that frame is written. application TLS is inside
// the retained QUIC stream and has its own independent close-notify and FIN.
type forwardingRelayConn struct {
	net.Conn
	close func() error
}

func (c *forwardingRelayConn) Close() error { return c.close() }

func (c *ForwardingConn) closeRelay() error {
	c.relayOnce.Do(func() {
		if c.options.EndRelay != nil {
			finish, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), time.Second)
			err := c.options.EndRelay(finish)
			// the owning transport may already have closed its send side.
			// that completed local close is idempotent; a joined independent
			// failure is not. these sentinels do not wrap net.ErrClosed.
			if failure.OnlyAny(err, quic.ErrStreamClosed, yamux.ErrStreamClosed) {
				err = nil
			}
			c.relayErr = forwardingCleanup("relay end", err)
			c.mu.Lock()
			graceful := c.relayGraceful
			c.mu.Unlock()
			if graceful && c.relay != nil {
				// packet receive cancellation can call Close while returning a
				// successful frame. drain here: waiting for its next Read would
				// wait on the same callback that is joining this close.
				until, _ := finish.Deadline()
				if err := c.relay.SetReadDeadline(until); err != nil {
					c.relayErr = errors.Join(c.relayErr, forwardingCleanup("relay drain deadline", err))
				} else {
					// the outer end frame is EOF, not a bootstrap TLS alert.
					_, _ = io.Copy(io.Discard, c.relay)
				}
			}
			cancel()
		}
		c.relayErr = errors.Join(c.relayErr, forwardingCleanup("relay stream", c.outer.Close()))
	})
	return c.relayErr
}

func forwardingCleanup(stage string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("close public peer %s: %w", stage, err)
}
