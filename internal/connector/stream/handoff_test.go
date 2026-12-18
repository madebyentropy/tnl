package stream

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/testutil/transporttest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type handoffControl struct {
	Control
	selections atomic.Int32
	withdraw   atomic.Bool
	failure    error
}

func (c *handoffControl) ResolveService(ctx context.Context, service string) (Run, error) {
	if c.selections.Add(1) > 1 {
		return Run{}, c.failure
	}
	return c.Control.ResolveService(ctx, service)
}

func (c *handoffControl) RenewConnectorPeerPair(ctx context.Context, service string, body controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
	next, err := c.Control.RenewConnectorPeerPair(ctx, service, body)
	if err == nil && c.withdraw.Load() {
		next.DrainUntil = new(next.Pair.ObservedAt.Add(time.Hour))
	}
	return next, err
}

func TestHandoffWithoutReplacementKeepsAdmittedStream(t *testing.T) {
	for _, name := range []string{"failed selection", "pinned publisher", "pinned display ID"} {
		transporttest.RunSimulated(t, name, func(t *testing.T) {
			f := newSimulatedConnectorFixture(t, "quic", nil)
			ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
			defer stop()
			c := &handoffControl{Control: f, failure: errors.New("replacement unavailable")}
			cfg := f.config
			cfg.Control = c
			var cleanupStarted atomic.Bool
			cfg.CleanupContext = func() context.Context {
				cleanupStarted.Store(true)
				return ctx
			}
			want, selections := c.failure, int32(2)
			switch name {
			case "pinned display ID":
				f.run.Pinned = true
				want, selections = errWithdrawn, 1
			case "pinned publisher":
				cfg.PublisherIdentityID = f.run.PairReady.PublisherIdentityId
				want, selections = errWithdrawn, 1
				other := cfg
				other.PublisherIdentityID = connectorID(t, opaqueid.PublisherIdentityPrefix)
				if err := validateConnectorRun(other, f.run); !errors.Is(err, ErrServiceConnection) {
					t.Fatal("accepted the wrong publisher", err)
				}
			}
			seen := make(chan time.Time, 1)
			cfg.ObserveWithdrawal = func(until time.Time) { seen <- until }
			session, err := Prepare(ctx, ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			app, local := net.Pipe()
			defer app.Close()
			deadline, _ := ctx.Deadline()
			_ = app.SetDeadline(deadline)
			visitor, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- session.Forward(visitor, &ownedStdioPipe{Conn: local}) }()
			echo := func(text string) {
				t.Helper()
				if _, err := io.WriteString(app, text); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, len(text))
				if _, err := io.ReadFull(app, buf); err != nil || string(buf) != text {
					t.Fatal("lost admitted stream", err)
				}
			}
			echo("before withdrawal")
			c.withdraw.Store(true)
			select {
			case <-seen:
			case <-ctx.Done():
				t.Fatal("missing withdrawal", context.Cause(session.Context()))
			}
			const arrivals = 4
			results := make(chan error, arrivals)
			for range arrivals {
				go func() {
					client, local := net.Pipe()
					defer client.Close()
					results <- session.Forward(ctx, &ownedStdioPipe{Conn: local})
				}()
			}
			for range arrivals {
				if err := <-results; !errors.Is(err, want) {
					t.Fatal("unexpected new connection outcome", err)
				}
			}
			echo("after withdrawal")
			if cleanupStarted.Load() {
				t.Fatal("replacement failure started the connector shutdown deadline")
			}
			if c.selections.Load() != selections || session.Context().Err() != nil {
				t.Fatal("unexpected reselection or premature close", c.selections.Load(), context.Cause(session.Context()))
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal("abort admitted stream", err)
			}
			if cleanupStarted.Load() {
				t.Fatal("canceling the visitor started the connector shutdown deadline")
			}
			select {
			case <-session.Context().Done():
				if !errors.Is(context.Cause(session.Context()), want) {
					t.Fatal("lost withdrawal cause", context.Cause(session.Context()))
				}
			case <-ctx.Done():
				t.Fatal("session did not finish after the last stream")
			}
			if err := session.Close(); err != nil {
				t.Fatal("session cleanup failed", err)
			}
			if !cleanupStarted.Load() {
				t.Fatal("final cleanup skipped the owner deadline")
			}
		})
	}
}
