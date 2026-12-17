package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/lambdamicrovms"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/transport/microvm"
)

const hooks = "/aws/lambda-microvms/runtime/v1/"

// no process key, credentials, timers or network clients exist in the image.
// the run hook starts exactly one publisher after snapshot restoration.
func serveHooks(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var mu sync.Mutex
	var started, stopping bool
	done := make(chan struct{})
	var runErr error
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+hooks+"ready", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("POST "+hooks+"run", func(w http.ResponseWriter, r *http.Request) {
		var event struct {
			ID      string `json:"microvmId"`
			Payload string `json:"runHookPayload"`
		}
		var demand microvm.Activation
		if json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 8192), &event) != nil || !microvm.ValidID(event.ID) ||
			json.Unmarshal([]byte(event.Payload), &demand, json.RejectUnknownMembers(true)) != nil || !demand.Valid(time.Now()) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if started || stopping || ctx.Err() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		started = true
		go func() {
			runErr = runVM(ctx, event.ID, demand)
			if runErr != nil {
				log.Print("microvm=stopped_with_error")
			}
			close(done)
		}()
	})
	mux.HandleFunc("POST "+hooks+"terminate", func(_ http.ResponseWriter, req *http.Request) {
		mu.Lock()
		stopping = true
		running := started
		mu.Unlock()
		cancel()
		if running {
			select {
			case <-done:
			case <-req.Context().Done():
			case <-time.After(4 * time.Second):
			}
		}
	})
	server := &http.Server{Addr: ":9000", Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	errs := make(chan error, 1)
	go func() { errs <- server.ListenAndServe() }()
	var serveErr error
	select {
	case <-parent.Done():
	case serveErr = <-errs:
	}
	cancel()
	err := server.Close()
	if serveErr == nil {
		serveErr = <-errs
	}
	if !errors.Is(serveErr, http.ErrServerClosed) {
		err = errors.Join(err, serveErr)
	}
	mu.Lock()
	stopping = true
	running := started
	mu.Unlock()
	if running {
		<-done
		err = errors.Join(err, runErr)
	}
	return err
}

// hold one reservation from admission through physical close, across every
// service on the VM. polling a heartbeat count would miss short connections
// and race first use. an idle database socket is still a reservation.
type idleGate struct {
	mu         sync.Mutex
	users      int
	quietSince time.Time
	retired    bool
	wake       chan struct{}
}

func newIdleGate() *idleGate {
	return &idleGate{quietSince: time.Now(), wake: make(chan struct{}, 1)}
}

func (g *idleGate) Acquire(ctx context.Context) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.retired || ctx.Err() != nil {
		return nil, errors.New("MicroVM admission closed")
	}
	g.users++
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.users--
		if g.users == 0 {
			g.resetLocked()
		}
	}), nil
}

func (g *idleGate) resetLocked() {
	g.quietSince = time.Now()
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

func (g *idleGate) activity() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.retired {
		g.resetLocked()
	}
}

func (g *idleGate) wait(ctx context.Context, idle time.Duration, finishBy time.Time, withdraw chan<- time.Time) {
	// reserve a minute for an in-progress session before the hard cutoff.
	drainAt := finishBy.Add(-time.Minute)
	for ctx.Err() == nil {
		g.mu.Lock()
		next := drainAt
		if quiet := g.quietSince.Add(idle); g.users == 0 && quiet.Before(next) {
			next = quiet
		}
		if !time.Now().Before(next) {
			g.retired = true
			g.mu.Unlock()
			until := time.Now().Add(time.Minute)
			if finishBy.Before(until) {
				until = finishBy
			}
			select {
			case withdraw <- until:
			case <-ctx.Done():
			}
			return
		}
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-g.wake:
		case <-time.After(time.Until(next)):
		}
	}
}

func runVM(ctx context.Context, id string, demand microvm.Activation) (result error) {
	cfg, err := runtimeConfig(ctx)
	if err != nil {
		return err
	}
	compute := lambdamicrovms.NewFromConfig(cfg)
	defer func() {
		// the AWS call can itself trigger /terminate. finish cleanup and
		// relinquish authority first. only the launcher confirms termination.
		if ctx.Err() != nil {
			return
		}
		terminate, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		_, err := compute.TerminateMicrovm(terminate, &lambdamicrovms.TerminateMicrovmInput{MicrovmIdentifier: &id})
		if err != nil && ctx.Err() == nil {
			result = errors.Join(result, err)
		}
	}()
	idle, err := time.ParseDuration(os.Getenv("IDLE_TIMEOUT"))
	if err != nil || idle < time.Minute || idle > time.Hour {
		return errors.New("invalid idle timeout")
	}
	r, err := publisher(cfg, demand.Reference, "", "", "")
	if err != nil {
		return err
	}
	gate := newIdleGate()
	withdraw := make(chan time.Time, 1)
	r.ActivationID, r.AssignmentID = demand.ID, demand.AssignmentID
	r.Protection, r.Withdraw = gate, withdraw
	var services, ready int
	r.Observe = func(s deployment.IntegrationStatus) {
		if s.Services > services || s.Ready > ready {
			gate.activity()
		}
		services, ready = s.Services, s.Ready
		recordStatus(s)
	}
	// count from the earliest possible launch, not completion of the hook.
	finishBy := time.Unix(demand.ExpiresAt, 0).Add(8*time.Hour - 30*time.Second - time.Minute)
	owner, stop := context.WithDeadline(ctx, finishBy)
	var wg sync.WaitGroup
	wg.Go(func() { gate.wait(owner, idle, finishBy, withdraw) })
	result = r.Serve(owner)
	stop()
	wg.Wait()
	return result
}
