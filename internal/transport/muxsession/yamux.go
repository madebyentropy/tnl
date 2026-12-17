package muxsession

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
)

const defaultMaxIncomingStreams = 4096

// FIN/RST queueing in yamux ignores stream deadlines. if even a control
// frame cannot be queued within this interval, abort the owned transport.
const streamCloseTimeout = time.Second

var errStreamCleanupBlocked = errors.New("muxsession: stream cleanup blocked transport writer")

func transportTLSConfig(config *tls.Config, serverName string, server bool) (*tls.Config, error) {
	return transportTLSConfigForALPN(config, serverName, server, ALPN)
}

func transportTLSConfigForALPN(config *tls.Config, serverName string, server bool, alpn string) (*tls.Config, error) {
	if config == nil {
		return nil, errors.New("muxsession: TLS configuration is required")
	}
	result := tlspolicy.RequirePostQuantum(config)
	withTransportALPN(result, alpn)
	if !server {
		result.ServerName = serverName
	}
	return result, nil
}

// the policy owns this configuration and every dynamically selected clone.
func withTransportALPN(result *tls.Config, alpn string) {
	result.NextProtos = []string{alpn}
	if selectConfig := result.GetConfigForClient; selectConfig != nil {
		result.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			selected, err := selectConfig(hello)
			if selected == nil || err != nil {
				return nil, err
			}
			selected.NextProtos = []string{alpn}
			return selected, nil
		}
	}
}

func requireTransportALPN(state tls.ConnectionState, alpn string) error {
	if state.NegotiatedProtocol != alpn {
		return fmt.Errorf("%w: negotiated ALPN %q; want %q", ErrIncompatibleTunnel, state.NegotiatedProtocol, alpn)
	}
	return nil
}

func yamuxConfig(maxIncoming int) *yamux.Config {
	if maxIncoming <= 0 {
		maxIncoming = defaultMaxIncomingStreams
	}
	config := yamux.DefaultConfig()
	config.AcceptBacklog = min(maxIncoming, 256)
	config.MaxIncomingStreams = uint32(maxIncoming)
	config.InitialStreamWindowSize = 256 << 10
	config.MaxStreamWindowSize = 1 << 20
	config.MaxMessageSize = 64 << 10
	config.ConnectionWriteTimeout = 10 * time.Second
	config.KeepAliveInterval = 30 * time.Second
	config.LogOutput = io.Discard
	return config
}

type acceptResult struct {
	stream Stream
	err    error
}

type yamuxSession struct {
	rtt        rttObservation
	rttDone    <-chan struct{}
	session    *yamux.Session
	network    net.Conn
	owned      *yamuxNetwork
	accepted   chan acceptResult
	acceptDone chan struct{}
	done       <-chan struct{}
	closeOnce  sync.Once
	closeErr   error

	mu       sync.Mutex
	err      error
	abortErr error
}

func newYamuxSession(network net.Conn, client bool, maxIncoming int) (*yamuxSession, error) {
	var (
		session *yamux.Session
		err     error
	)
	// yamux closes its connection from inside the failed writer before publishing
	// shutdown. TLS close-notify can block there and make OpenStream ignore its
	// context while waiting for shutdown; close the owned socket without an alert.
	owned := &yamuxNetwork{Conn: network}
	// a new yamux estimator is zero. record that baseline before its own
	// measurement worker can complete the initial exchange.
	started := time.Now()
	if client {
		session, err = yamux.Client(owned, yamuxConfig(maxIncoming), nil)
	} else {
		session, err = yamux.Server(owned, yamuxConfig(maxIncoming), nil)
	}
	if err != nil {
		_ = owned.Close()
		return nil, fmt.Errorf("muxsession: start yamux: %w", err)
	}
	result := &yamuxSession{
		rtt:        rttObservation{readAt: started},
		session:    session,
		network:    network,
		owned:      owned,
		accepted:   make(chan acceptResult),
		acceptDone: make(chan struct{}),
		done:       session.CloseChan(),
	}
	result.rttDone = result.rtt.watch(result.done, result.rttEstimate)
	go result.acceptLoop()
	return result, nil
}

type yamuxNetwork struct {
	submissions networkSubmissions
	net.Conn
	closeOnce sync.Once
	closeErr  error
	mu        sync.Mutex
	readErr   error
	writeErr  error
}

func (c *yamuxNetwork) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		if c.readErr == nil {
			c.readErr = err
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *yamuxNetwork) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.submissions.complete(p, n)
	if err != nil {
		c.mu.Lock()
		if c.writeErr == nil {
			c.writeErr = err
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *yamuxNetwork) Close() error {
	c.closeOnce.Do(func() {
		network := c.Conn
		if secure, ok := network.(*tls.Conn); ok {
			network = secure.NetConn()
		}
		c.closeErr = socketCloseError(network.Close())
	})
	return c.closeErr
}

func socketCloseError(err error) error {
	for leaf := err; leaf != nil; leaf = errors.Unwrap(leaf) {
		if leaf == net.ErrClosed {
			return nil
		}
		if timeout, ok := leaf.(net.Error); ok && timeout.Timeout() {
			break
		}
	}
	return err
}

func (s *yamuxSession) OpenStream(ctx context.Context) (Stream, error) {
	stream, err := s.session.OpenStream(ctx)
	if err != nil {
		s.recordError(err)
		return nil, normalizeYamuxError(err)
	}
	return &yamuxStream{Stream: stream, owner: s}, nil
}

func (s *yamuxSession) AcceptStream(ctx context.Context) (Stream, error) {
	select {
	case result := <-s.accepted:
		return result.stream, result.err
	case <-s.done:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (s *yamuxSession) Close() error {
	s.closeOnce.Do(func() {
		// let yamux publish its local shutdown reason before its abortive
		// socket close wakes the reader. yamux joins I/O but discards the
		// result of closing the socket; read that result from the owner.
		s.closeErr = errors.Join(s.session.Close(), s.owned.Close())
		s.owned.submissions.close()
		<-s.rttDone
		<-s.acceptDone
		s.recordError(s.closeErr)
	})
	return s.closeErr
}

func (s *yamuxSession) Done() <-chan struct{} { return s.done }

func (s *yamuxSession) LocalAddr() net.Addr  { return s.network.LocalAddr() }
func (s *yamuxSession) RemoteAddr() net.Addr { return s.network.RemoteAddr() }
func (s *yamuxSession) TLSConnectionState() tls.ConnectionState {
	if secure, ok := s.network.(interface{ TLSConnectionState() tls.ConnectionState }); ok {
		return secure.TLSConnectionState()
	}
	if secure, ok := s.network.(*tls.Conn); ok {
		return secure.ConnectionState()
	}
	return tls.ConnectionState{}
}

func (s *yamuxSession) Err() error {
	select {
	case <-s.done:
	default:
		return nil
	}
	s.mu.Lock()
	abortErr := s.abortErr
	recorded := s.err
	s.mu.Unlock()
	if abortErr != nil {
		return abortErr
	}
	// a closed yamux session reports its reason even if the accept loop has
	// not yet observed the close.
	_, err := s.session.OpenStream(context.Background())
	if err != nil {
		return normalizeYamuxError(err)
	}
	if recorded != nil {
		return normalizeYamuxError(recorded)
	}
	return ErrClosed
}

func (s *yamuxSession) acceptLoop() {
	defer close(s.acceptDone)
	for {
		stream, err := s.session.AcceptStream()
		if err != nil {
			s.recordError(err)
			return
		}
		select {
		case s.accepted <- acceptResult{stream: &yamuxStream{Stream: stream, owner: s}}:
		case <-s.done:
			_ = stream.Close()
			return
		}
	}
}

func (s *yamuxSession) recordError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
}

func (s *yamuxSession) recordAbort(err error) {
	s.mu.Lock()
	s.abortErr = err
	s.mu.Unlock()
}

func normalizeYamuxError(err error) error {
	if err == nil {
		return nil
	}
	if yamuxTerminalCloseOnly(err, yamux.ErrSessionShutdown) ||
		yamuxTerminalCloseOnly(err, yamux.ErrRemoteGoAway) ||
		yamuxTerminalCloseOnly(err, yamux.ErrStreamClosed) ||
		NormalSessionCloseOnly(err) {
		return ErrClosed
	}
	return err
}

type yamuxStream struct {
	writes streamSubmissions
	*yamux.Stream
	owner *yamuxSession
}

func (s *yamuxStream) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	return n, s.operationError(err)
}

func (s *yamuxStream) Write(p []byte) (int, error) {
	n, err := s.writes.writeStream(s.owner, s.Stream, p)
	return n, s.operationError(err)
}

// yamux can select the writer failure for the session but force-close its
// streams with the reader's consequent socket close. report the selected
// cause only for that exact reset, never for a peer reset or another failure.
func (s *yamuxStream) operationError(err error) error {
	if err == nil || !errors.Is(err, yamux.ErrStreamReset) {
		return err
	}
	terminal := s.owner.Err()
	if terminal == nil {
		return err
	}
	return s.owner.owned.resetCause(err, terminal)
}

func (c *yamuxNetwork) resetCause(err, terminal error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if NormalSessionCloseOnly(c.readErr) && yamuxTerminalCloseOnly(err, c.readErr) && yamuxTerminalCloseOnly(terminal, c.writeErr) {
		return fmt.Errorf("%w: connection closed: %w", yamux.ErrStreamReset, terminal)
	}
	return err
}

// JoinedLocalClose reports an I/O result from explicit local shutdown after
// the stream's socket and workers have closed without error. only yamux
// currently provides this evidence; peer resets are not local close results.
func JoinedLocalClose(stream Stream, err error) bool {
	s, ok := stream.(*yamuxStream)
	if !ok || err != yamux.ErrSessionShutdown {
		return false
	}
	select {
	case <-s.owner.Done():
	default:
		return false
	}
	if s.owner.Close() != nil {
		return false
	}
	s.owner.mu.Lock()
	aborted := s.owner.abortErr != nil
	s.owner.mu.Unlock()
	// a failing yamux writer can publish its own reason before a concurrent
	// local close stops the streams. inspect the unnormalized session reason.
	_, reason := s.owner.session.OpenStream(context.Background())
	return !aborted && reason == yamux.ErrSessionShutdown
}

func (s *yamuxStream) Close() error {
	err := s.closeBounded(func() error {
		// yamux returns our own ResetWithError result from every later
		// Close. the stream is already retired. keep remote resets and
		// let closeBounded join any independent socket failure.
		err := s.Stream.Close()
		if reset, ok := err.(*yamux.StreamError); ok && !reset.Remote {
			return nil
		}
		return err
	})
	select {
	case <-s.owner.Done():
	default:
		return normalizeYamuxError(err)
	}
	// yamux can record a writer failure before a reader or local close wins
	// forceClose. retain those exact owned causes, then join physical cleanup;
	// the session's selected operation failure remains available through Err.
	_, terminal := s.owner.session.OpenStream(context.Background())
	if err != nil && !s.owner.streamCloseCauseOnly(err, terminal) {
		return normalizeYamuxError(err)
	}
	if cleanup := s.owner.Close(); cleanup != nil {
		return errors.Join(err, cleanup)
	}
	s.owner.mu.Lock()
	aborted := s.owner.abortErr
	s.owner.mu.Unlock()
	if aborted != nil {
		return errors.Join(err, aborted)
	}
	return nil
}

func (s *yamuxSession) streamCloseCauseOnly(err, terminal error) bool {
	if yamuxTerminalCloseOnly(err, terminal) || yamuxTerminalCloseOnly(err, yamux.ErrSessionShutdown) {
		return true
	}
	s.owned.mu.Lock()
	read, write := s.owned.readErr, s.owned.writeErr
	s.owned.mu.Unlock()
	// match the whole result to one exact producer, never an arbitrary EOF,
	// equal-looking error, or a join containing an independent failure.
	return yamuxTerminalCloseOnly(err, read) || yamuxTerminalCloseOnly(err, write)
}

// SessionCloseCauseOnly recognizes a failed stream operation caused by an
// already terminated session. the caller still owns and checks stream Close.
func SessionCloseCauseOnly(session Session, err error) bool {
	if err == nil {
		return false
	}
	select {
	case <-session.Done():
	default:
		return false
	}
	if owner, ok := session.(*yamuxSession); ok {
		_, terminal := owner.session.OpenStream(context.Background())
		return owner.streamCloseCauseOnly(err, terminal)
	}
	return yamuxTerminalCloseOnly(err, session.Err())
}

func yamuxTerminalCloseOnly(err, terminal error) bool {
	if err == nil || terminal == nil {
		return false
	}
	if reflect.TypeOf(terminal).Comparable() && err == terminal {
		return true
	}
	switch err.(type) {
	case *yamux.StreamError, *yamux.GoAwayError, *QUICTransportCloseError:
		// a separate reset or physical close is not session propagation.
		return false
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		return false
	}
	switch cause := err.(type) {
	case interface{ Unwrap() []error }:
		children := cause.Unwrap()
		if len(children) == 2 && children[0] == yamux.ErrStreamReset &&
			reflect.TypeOf(terminal).Comparable() && children[1] == terminal {
			// yamux's forceClose adds exactly this reset marker to the cause.
			return true
		}
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !yamuxTerminalCloseOnly(child, terminal) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return yamuxTerminalCloseOnly(cause.Unwrap(), terminal)
	default:
		return false
	}
}

func (s *yamuxStream) CloseWrite() error {
	return normalizeYamuxError(s.operationError(s.closeBounded(s.Stream.CloseWrite)))
}

func (s *yamuxStream) Reset(code uint32) error {
	return normalizeYamuxError(s.closeBounded(func() error { return s.Stream.ResetWithError(code) }))
}

func (s *yamuxStream) closeBounded(closeStream func() error) error {
	done := make(chan struct{})
	var abortErr error
	timer := time.AfterFunc(streamCloseTimeout, func() {
		s.owner.recordAbort(errStreamCleanupBlocked)
		abortErr = errors.Join(errStreamCleanupBlocked, s.owner.Close())
		close(done)
	})
	err := closeStream()
	if !timer.Stop() {
		<-done
	}
	// successful local session shutdown already closed and joined this stream.
	// yamux retains that shutdown as its write error, not a failed FIN.
	if abortErr == nil && JoinedLocalClose(s, err) {
		return nil
	}
	return errors.Join(err, abortErr)
}
