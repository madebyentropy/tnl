package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/publisher/ecstask"
)

const healthAddr = "127.0.0.1:9100"

func healthy() bool {
	client := http.Client{Timeout: time.Second}
	res, err := client.Get("http://" + healthAddr + "/health")
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == http.StatusNoContent
}

func serveTask(ctx context.Context) (result error) {
	drain, err := time.ParseDuration(os.Getenv("DRAIN_TIMEOUT"))
	if err != nil || drain < time.Minute || drain > time.Hour {
		return errors.New("invalid ECS drain timeout")
	}
	cfg, err := runtimeConfig(ctx)
	if err != nil {
		return err
	}
	task, err := ecstask.Identify(ctx, cfg, os.Getenv("ECS_CONTAINER_METADATA_URI_V4"), os.Getenv("ACCOUNT"), os.Getenv("CLUSTER"), os.Getenv("SERVICE"))
	if err != nil {
		return err
	}
	r, err := publisher(cfg, os.Getenv("INSTALLATION"), task.Cluster, task.Service, task.ID)
	if err != nil {
		return err
	}
	p, err := ecstask.New(os.Getenv("ECS_AGENT_URI"))
	if err != nil {
		return err
	}
	r.Protection, r.Withdraw = p, p.Withdrawal()
	var healthy, ready atomic.Bool
	r.Observe = func(s deployment.IntegrationStatus) {
		// gate a replacement on initial readiness. once serving, a failing
		// target must not make ECS kill unrelated sessions on this task.
		// pending installations can finish CloudFormation before approval.
		serving := s.Current && s.Ready == s.Services && s.Failed == 0
		ready.Store(serving)
		if s.PendingApproval || serving {
			healthy.Store(true)
		}
		recordStatus(s)
	}
	listener, err := net.Listen("tcp", healthAddr)
	if err != nil {
		return err
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" || !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	// ECS sends SIGTERM on scale-in, including the last idle task. announce
	// withdrawal so idle connectors can detach before their peer disappears.
	// leave the rest of the 120-second stop timeout for joined cleanup.
	owner, stop := context.WithCancel(context.WithoutCancel(ctx))
	protect, release := context.WithCancel(context.WithoutCancel(ctx))
	protected := make(chan error, 1)
	stopped := make(chan error, 1)
	var workers sync.WaitGroup
	go func() { protected <- p.Run(protect) }()
	go func() { stopped <- server.Serve(listener); stop() }()
	workers.Go(func() {
		select {
		case <-owner.Done():
			return
		case <-ctx.Done():
		}
		p.Retire(min(drain, 90*time.Second))
		select {
		case <-owner.Done():
		case <-time.After(90 * time.Second):
			stop()
		}
	})
	workers.Go(func() {
		reportVisitors(owner, os.Stdout, r.Reference, &ready, p.TakePeak)
	})
	workers.Go(func() {
		task.WatchRollout(owner, func() {
			log.Print("deployment=replaced")
			p.Retire(drain)
		})
	})
	result = r.Serve(owner)
	stop()
	workers.Wait()
	release()
	result = errors.Join(result, <-protected, server.Close())
	if err := <-stopped; !errors.Is(err, http.ErrServerClosed) {
		result = errors.Join(result, err)
	}
	return result
}
