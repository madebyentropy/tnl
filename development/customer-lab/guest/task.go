package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/ecstask"
)

const healthAddr = "127.0.0.1:9100"

func healthy() bool {
	client := http.Client{Timeout: time.Second}
	r, err := client.Get("http://" + healthAddr + "/health")
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == http.StatusNoContent
}

// hold a simulated visitor across an ECS rollout. only the lab uses a timer;
// service runs hold protection until their visitor has physically closed.
func task() (result error) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	hold, err := time.ParseDuration(os.Getenv("HOLD"))
	if err != nil || hold < 0 || hold > time.Hour {
		return errors.New("invalid hold duration")
	}
	p, err := ecstask.New(os.Getenv("ECS_AGENT_URI"))
	if err != nil {
		return err
	}
	protect, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan error, 1)
	go func() { done <- p.Run(protect) }()
	defer func() {
		cancel()
		result = errors.Join(result, <-done)
	}()
	setup, finish := context.WithTimeout(ctx, 20*time.Second)
	release, err := p.Acquire(setup)
	finish()
	if err != nil {
		return err
	}
	defer release()
	log.Printf("protection=confirmed hold=%s", hold)
	if err := identity(ctx, "", ""); err != nil {
		return err
	}
	if !probe(ctx, "ia_0123456789abcdefghijkl") {
		return errors.New("publisher probe failed")
	}
	listener, err := net.Listen("tcp", healthAddr)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
		ReadHeaderTimeout: time.Second,
	}
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()
	log.Print("probe=ready")
	finishAt := time.Now().Add(hold)
	timer := time.NewTimer(hold)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			log.Print("visitor=closed")
			release()
		case until := <-p.Withdrawal():
			log.Printf("protection=withdrawn remaining=%s", time.Until(until))
			if until.Before(finishAt) {
				timer.Reset(time.Until(until))
			}
		case <-ctx.Done():
			err := server.Close()
			if serveErr := <-stopped; serveErr != http.ErrServerClosed {
				err = errors.Join(err, serveErr)
			}
			return err
		case err := <-stopped:
			return err
		}
	}
}
