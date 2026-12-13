package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

// DeliveryConn owns one visitor's data and completion streams, never the peer.
// full close waits for consumed publisher bytes; a half-close does not finish
// the visitor or interrupt a sibling on the shared session.
type DeliveryConn struct {
	ctx             context.Context
	cancel          context.CancelFunc
	data, finish    muxsession.Stream
	publisher       bool
	drainTimeout    time.Duration
	mu              sync.Mutex
	closed          bool
	readUntil       time.Time
	readMu, writeMu sync.Mutex
	writeOnce       sync.Once
	writeErr        error
	delivered       chan struct{}
	deliveryOnce    sync.Once
	ackDone         chan struct{}
	ackErr          error
	stop            func() bool
	stopped         chan struct{}
	interruptErr    error
	once            sync.Once
	err             error
}

func NewDeliveryConn(parent context.Context, data, finish muxsession.Stream, publisher bool, drainTimeout time.Duration) (*DeliveryConn, error) {
	if parent == nil || data == nil || finish == nil || drainTimeout < 0 {
		return nil, ErrConfiguration
	}
	ctx, cancel := context.WithCancel(parent)
	c := &DeliveryConn{ctx: ctx, cancel: cancel, data: data, finish: finish, publisher: publisher, drainTimeout: max(time.Second, drainTimeout), delivered: make(chan struct{}), ackDone: make(chan struct{}), stopped: make(chan struct{})}
	c.stop = context.AfterFunc(ctx, func() { defer close(c.stopped); c.interruptErr = errors.Join(data.Reset(0), finish.Reset(0)) })
	if !publisher {
		go func() { defer close(c.ackDone); c.ackErr = c.acknowledge() }()
	} else {
		close(c.ackDone)
	}
	return c, nil
}

func (c *DeliveryConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	n, err := c.data.Read(b)
	if err == io.EOF {
		c.deliveryOnce.Do(func() { close(c.delivered) })
	}
	return n, err
}
func (c *DeliveryConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, io.ErrClosedPipe
	}
	return c.data.Write(b)
}
func (c *DeliveryConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.writeOnce.Do(func() { c.writeErr = c.data.CloseWrite() })
	return c.writeErr
}
func (c *DeliveryConn) LocalAddr() net.Addr  { return c.data.LocalAddr() }
func (c *DeliveryConn) RemoteAddr() net.Addr { return c.data.RemoteAddr() }
func (c *DeliveryConn) SetDeadline(until time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readUntil = until
	return errors.Join(c.data.SetDeadline(until), c.finish.SetReadDeadline(until))
}
func (c *DeliveryConn) SetReadDeadline(until time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readUntil = until
	return errors.Join(c.data.SetReadDeadline(until), c.finish.SetReadDeadline(until))
}
func (c *DeliveryConn) SetWriteDeadline(until time.Time) error { return c.data.SetWriteDeadline(until) }

// Abort interrupts this visitor without waiting for graceful packet recovery.
// Close still joins the resets and reports independent cleanup failures.
func (c *DeliveryConn) Abort() { c.cancel() }

func (c *DeliveryConn) readEnd(ctx context.Context) error {
	until, _ := ctx.Deadline()
	c.mu.Lock()
	if !c.readUntil.IsZero() && (until.IsZero() || c.readUntil.Before(until)) {
		until = c.readUntil
	}
	err := c.finish.SetReadDeadline(until)
	c.mu.Unlock()
	if err != nil {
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
func (c *DeliveryConn) acknowledge() error {
	if err := c.readEnd(c.ctx); err != nil {
		return err
	}
	select {
	case <-c.delivered:
		return c.finish.CloseWrite()
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	}
}

// interruptDelivery bounds lock acquisition as well as stream i/o. stopping it
// joins any reset already in progress and retains its independent failures.
func interruptDelivery(ctx context.Context, data, finish muxsession.Stream) func() error {
	done := make(chan struct{})
	var err error
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		err = errors.Join(data.Reset(0), finish.Reset(0))
	})
	return func() error {
		if !stop() {
			<-done
		}
		return errors.Join(context.Cause(ctx), err)
	}
}

func (c *DeliveryConn) complete(ctx context.Context) (result error) {
	join := interruptDelivery(ctx, c.data, c.finish)
	defer func() { result = errors.Join(result, join()) }()
	if err := c.data.SetWriteDeadline(time.Now()); err != nil {
		return err
	}
	if err := c.CloseWrite(); err != nil {
		return err
	}
	if c.publisher {
		if err := c.finish.CloseWrite(); err != nil {
			return err
		}
		return c.readEnd(ctx)
	}
	until, _ := ctx.Deadline()
	c.mu.Lock()
	if !c.readUntil.IsZero() && c.readUntil.Before(until) {
		until = c.readUntil
	}
	err := c.data.SetReadDeadline(until)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if _, err := io.Copy(io.Discard, c.data); err != nil && !muxsession.NormalSessionCloseOnly(err) {
		return err
	}
	c.deliveryOnce.Do(func() { close(c.delivered) })
	select {
	case <-c.ackDone:
		return c.ackErr
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}
func (c *DeliveryConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		if c.ctx.Err() == nil {
			drain, finish := context.WithTimeout(c.ctx, c.drainTimeout)
			c.err = c.complete(drain)
			finish()
		}
		if !c.stop() {
			<-c.stopped
		}
		c.cancel()
		c.err = errors.Join(c.err, c.interruptErr)
		if c.err == nil {
			c.err = errors.Join(c.data.Close(), c.finish.Close())
		} else {
			c.err = errors.Join(c.err, c.data.Reset(0), c.finish.Reset(0))
		}
		c.readMu.Lock()
		//lint:ignore SA2001 join the interrupted reader before returning.
		c.readMu.Unlock()
		c.writeMu.Lock()
		//lint:ignore SA2001 join the interrupted writer before returning.
		c.writeMu.Unlock()
		<-c.ackDone
		if c.ackErr != nil && !failure.Only(c.ackErr, context.Cause(c.ctx)) && !muxsession.NormalSessionCloseOnly(c.ackErr) {
			c.err = errors.Join(c.err, c.ackErr)
		}
	})
	return c.err
}
