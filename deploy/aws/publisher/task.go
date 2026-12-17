package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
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
	var healthy atomic.Bool
	r.Observe = func(s deployment.IntegrationStatus) {
		// gate a replacement on initial readiness. once serving, a failing
		// target must not make ECS kill unrelated sessions on this task.
		// pending installations can finish CloudFormation before approval.
		if s.PendingApproval || s.Current && s.Ready == s.Services && s.Failed == 0 {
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
	owner, stop := context.WithCancel(ctx)
	protect, release := context.WithCancel(context.WithoutCancel(ctx))
	protected := make(chan error, 1)
	stopped := make(chan error, 1)
	watched := make(chan struct{})
	go func() { protected <- p.Run(protect) }()
	go func() { stopped <- server.Serve(listener); stop() }()
	go func() {
		defer close(watched)
		task.WatchRollout(owner, func() {
			log.Print("deployment=replaced")
			p.Retire(drain)
		})
	}()
	result = r.Serve(owner)
	stop()
	<-watched
	release()
	result = errors.Join(result, <-protected, server.Close())
	if err := <-stopped; !errors.Is(err, http.ErrServerClosed) {
		result = errors.Join(result, err)
	}
	return result
}
