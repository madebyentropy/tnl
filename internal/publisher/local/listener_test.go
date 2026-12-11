package local

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type localAPIShutdownListener struct {
	net.Listener
	acceptEntered chan struct{}
	acceptRelease <-chan struct{}
	closes        atomic.Int32
	closeErr      error
}

func (l *localAPIShutdownListener) Accept() (net.Conn, error) {
	close(l.acceptEntered)
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.acceptRelease
	}
	return conn, err
}

func (l *localAPIShutdownListener) Close() error {
	l.closes.Add(1)
	return errors.Join(l.Listener.Close(), l.closeErr)
}

func TestLocalAPIShutdownSharesFirstListenerCloseAndJoinsServe(t *testing.T) {
	independent := errors.New("independent local listener close failure")
	for _, test := range []struct {
		name string
		err  error
	}{
		{"clean", nil},
		{"independent cancellation", errors.Join(context.Canceled, independent)},
		{"first close failed", net.ErrClosed},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			raw, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			released := make(chan struct{})
			release := sync.OnceFunc(func() { close(released) })
			physical := &localAPIShutdownListener{Listener: raw, acceptEntered: make(chan struct{}), acceptRelease: released, closeErr: test.err}
			listener := ownLocalAPIListener(physical)
			server := &http.Server{ReadHeaderTimeout: time.Second}
			shutdownEntered := make(chan struct{})
			server.RegisterOnShutdown(func() { close(shutdownEntered) })
			served, shutdown := make(chan error, 1), make(chan error, 1)
			var workers sync.WaitGroup
			t.Cleanup(func() {
				release()
				_ = listener.Close()
				_ = server.Close()
				workers.Wait()
			})
			workers.Go(func() { served <- server.Serve(listener) })
			select {
			case <-physical.acceptEntered:
			case <-ctx.Done():
				t.Fatal("local HTTP server did not enter accept", context.Cause(ctx))
			}
			first := listener.Close()
			workers.Go(func() { shutdown <- server.Shutdown(ctx) })
			select {
			case <-shutdownEntered:
			case <-ctx.Done():
				t.Fatal("local HTTP shutdown did not fence its listener", context.Cause(ctx))
			}
			select {
			case err := <-shutdown:
				t.Fatal("local HTTP shutdown did not join the entered accept", err)
			default:
			}
			release()
			select {
			case err := <-shutdown:
				if err != first {
					t.Fatal("HTTP shutdown changed the owner's first listener-close result", first, err)
				}
			case <-ctx.Done():
				t.Fatal("local HTTP shutdown did not join", context.Cause(ctx))
			}
			select {
			case err := <-served:
				if err != http.ErrServerClosed {
					t.Fatal("local HTTP serving lost its listener stop", err)
				}
			case <-ctx.Done():
				t.Fatal("local HTTP serving did not join", context.Cause(ctx))
			}
			if test.err == nil && first != nil || test.err != nil && !errors.Is(first, test.err) {
				t.Fatal("listener ownership lost a physical close result", first)
			}
			if listener.Close() != first || physical.closes.Load() != 1 {
				t.Fatal("local and HTTP owners repeated physical listener cleanup", physical.closes.Load())
			}
		})
	}
}
