package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
)

func (d *daemon) shutdown(timeout time.Duration) error {
	d.draining.Store(true)
	started := time.Now()
	owner := d.ctx
	if owner == nil {
		owner = context.Background()
	}
	drainCtx, cancelDrain := context.WithTimeout(context.WithoutCancel(owner), timeout)
	defer cancelDrain()
	var result error
	if d.redirectListener != nil {
		result = errors.Join(result, closeNetworkListener(d.redirectListener))
	}
	deadline := time.Now().Add(timeout)
	// watches can reconnect elsewhere without consuming the request drain budget.
	if d.stopPublisherWatch != nil {
		d.stopPublisherWatch()
	}
	controlErrors := make(chan error, 3)
	controlServers := 0
	for _, server := range []struct {
		name   string
		server *http.Server
	}{
		{name: "control API", server: d.controlServer},
		{name: "control HTTP redirect", server: d.controlRedirectServer},
		{name: "private control API", server: d.privateControlServer},
	} {
		if server.server != nil {
			controlServers++
			go func() {
				err := server.server.Shutdown(drainCtx)
				if err != nil {
					err = fmt.Errorf("shut down %s: %w", server.name, errors.Join(err, server.server.Close()))
				}
				controlErrors <- err
			}()
		}
	}
	for _, runtime := range d.ingresses {
		if runtime.rtt != nil {
			result = errors.Join(result, runtime.rtt.Close())
		}
		if runtime.server != nil {
			runtime.server.StopAccepting()
		}
	}
	// drain ingress visitors before closing recovery and audit reporters.
	for _, runtime := range d.ingresses {
		if runtime.controller != nil && runtime.controller.Ready(time.Now()) {
			result = errors.Join(result, shutdownStep("ingress_lease", func() error { return runtime.controller.Drain(drainCtx, deadline) }))
		}
		if runtime.server != nil {
			result = errors.Join(result, shutdownStep("ingress_visitors", func() error { return runtime.server.Drain(drainCtx) }))
		}
		// retire the peer streams while the relay and the shared UDP socket
		// can still carry the lifetime FIN and its reply.
		if runtime.forwarder != nil {
			result = errors.Join(result, runtime.forwarder.Close())
		}
		if runtime.recovery != nil {
			result = errors.Join(result, runtime.recovery.Close(drainCtx))
		}
		if runtime.audit != nil {
			result = errors.Join(result, shutdownStep("ingress_service_audit", func() error { return runtime.audit.Close(drainCtx) }))
		}
	}
	// relay publisher connections stay available until ingress has stopped
	// forwarding.
	for _, runtime := range d.relays {
		if runtime.controller != nil && runtime.controller.Ready(time.Now()) {
			result = errors.Join(result, shutdownStep("relay_lease", func() error { return runtime.controller.Drain(drainCtx, deadline) }))
		}
		for _, listener := range []net.Listener{runtime.tcpListener, runtime.internalListener} {
			if listener != nil {
				if err := closeNetworkListener(listener); err != nil {
					result = errors.Join(result, fmt.Errorf("close relay listener: %w", err))
				}
			}
		}
		if runtime.udpListener != nil {
			if err := runtime.udpListener.StopAccepting(); err != nil {
				result = errors.Join(result, fmt.Errorf("close relay QUIC listener: %w", err))
			}
		}
		if runtime.internalUDP != nil {
			result = errors.Join(result, runtime.internalUDP.StopAccepting())
		}
		if runtime.serviceRegistry != nil {
			err := shutdownStep("relay_connections", func() error { return runtime.serviceRegistry.Drain(drainCtx) })
			if err != nil && !failure.Only(err, context.DeadlineExceeded) && !failure.Only(err, context.Canceled) &&
				!failure.Only(err, net.ErrClosed) {
				result = errors.Join(result, fmt.Errorf("drain relay publisher connections: %w", err))
			}
		}
	}
	for range controlServers {
		result = errors.Join(result, <-controlErrors)
	}
	// admitted http requests keep their workers and database until drain finishes.
	// only then cancel component contexts and join their bounded cleanup.
	if d.cancel != nil {
		d.cancel()
	}
	for _, runtime := range d.relays {
		if runtime.serviceRegistry != nil {
			if err := runtime.serviceRegistry.Close(); err != nil {
				result = errors.Join(result, fmt.Errorf("close relay publisher connections: %w", err))
			}
		}
		if runtime.udpListener != nil {
			if err := closeNetworkListener(runtime.udpListener); err != nil {
				result = errors.Join(result, fmt.Errorf("close relay QUIC transport: %w", err))
			}
		}
		if runtime.internalUDP != nil {
			result = errors.Join(result, closeNetworkListener(runtime.internalUDP))
		}
	}
	cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(owner), 6*time.Second)
	defer cancelCleanup()
	if d.redirectServer != nil {
		err := d.redirectServer.Shutdown(cleanupCtx)
		// the redirect listener was already closed to stop plaintext accepts.
		if err != nil && !failure.Only(err, net.ErrClosed) {
			result = errors.Join(result, fmt.Errorf("shut down HTTP redirects: %w", errors.Join(err, d.redirectServer.Close())))
		}
	}
	if d.metricsServer != nil {
		if err := d.metricsServer.Shutdown(cleanupCtx); err != nil {
			result = errors.Join(result, fmt.Errorf("shut down observability: %w", err))
		}
	}
	for _, listener := range []net.Listener{d.controlListener, d.privateControlListener, d.controlRedirectListener} {
		if listener != nil {
			if err := closeNetworkListener(listener); err != nil {
				result = errors.Join(result, fmt.Errorf("close control listener: %w", err))
			}
		}
	}
	componentsDone := make(chan struct{})
	go func() {
		d.components.Wait()
		close(componentsDone)
	}()
	select {
	case <-componentsDone:
	case <-cleanupCtx.Done():
		result = errors.Join(result, fmt.Errorf("wait for process components: %w", cleanupCtx.Err()))
	}
	if d.database != nil {
		d.database.Close()
	}
	log.Printf("tnld shutdown elapsed=%s outcome=%s", time.Since(started).Round(time.Millisecond), shutdownOutcome(result))
	return result
}

func shutdownStep(stage string, run func() error) error {
	started := time.Now()
	err := run()
	log.Printf("tnld shutdown stage=%s elapsed=%s outcome=%s", stage, time.Since(started).Round(time.Millisecond), shutdownOutcome(err))
	return err
}

func shutdownOutcome(err error) string {
	switch {
	case err == nil:
		return "success"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "error"
	}
}

func closeNetworkListener(listener io.Closer) error {
	err := listener.Close()
	if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}
