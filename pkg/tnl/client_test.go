package tnl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func clientEnvironment(t *testing.T) *Environment {
	t.Helper()
	root := t.TempDir()
	t.Setenv("TNL_CONFIG", "")
	config := `{"version":1,"tnl":{"environments":{"local":{"services":{"orders":{"postgres":5432}}}}}}`
	if err := os.WriteFile(filepath.Join(root, "tnl.json"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	env, err := OpenEnvironment(t.Context(), "local", EnvironmentOptions{
		Directory: root, Services: map[string]string{"orders": "postgres"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Close(); err != nil {
			t.Error(err)
		}
	})
	return env
}

func TestClientCanceledWaiterLeavesSharedSetupForAnotherCaller(t *testing.T) {
	env := clientEnvironment(t)
	started, resume := make(chan struct{}), make(chan struct{})
	var created, closed atomic.Int32
	client, err := NewClient(env, "orders", ClientOptions[int32]{
		Create: func(ctx context.Context, _ Connection) (int32, error) {
			id := created.Add(1)
			if id == 1 {
				close(started)
			}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-resume:
				return id, nil
			}
		},
		Close: func(int32) error { closed.Add(1); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	waiter, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { _, err := client.Get(waiter); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatal("setup failed", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stop()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(resume)
	if id, err := client.Get(ctx); err != nil || id != 1 || created.Load() != 1 {
		t.Fatal("lost shared setup", id, err)
	}
	if err := env.Close(); err != nil || closed.Load() != 1 {
		t.Fatal("environment did not join the driver", err)
	}
	if _, err := client.Get(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("closed factory accepted work", err)
	}
}

func TestClientWithdrawalFencesSlowSetupAndRetainsFailedDrain(t *testing.T) {
	env := clientEnvironment(t)
	failed := errors.New("drain failed")
	started, resume := make(chan struct{}), make(chan struct{})
	var closed []int
	factory, err := NewClient(env, "orders", ClientOptions[int]{
		Create: func(ctx context.Context, settings Connection) (int, error) {
			if settings.Handoff == nil {
				close(started)
				select {
				case <-resume:
				case <-ctx.Done():
					return 0, ctx.Err()
				}
				return 1, nil
			}
			return 2, nil
		},
		Drain: func(id int, _ time.Time) error {
			if id != 1 {
				t.Error("drained the replacement")
			}
			return failed
		},
		Close: func(id int) error { closed = append(closed, id); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	old := Connection{TransportID: "one"}
	done := make(chan error, 1)
	go func() { _, err := factory.acquire(ctx, old); done <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	next := Connection{TransportID: "one", Handoff: &Handoff{Sequence: 2, DrainUntil: time.Now().Add(time.Minute)}}
	if id, err := factory.acquire(ctx, next); err != nil || id != 2 {
		t.Fatal("new work waited for the retiring driver", err)
	}
	close(resume)
	if err := <-done; !errors.Is(err, errWithdrawn) {
		t.Fatal("slow setup returned a retired driver", err)
	}
	if _, err := factory.acquire(ctx, old); !errors.Is(err, errWithdrawn) {
		t.Fatal("stale snapshot reopened the old pool", err)
	}
	if err := factory.Close(); !errors.Is(err, failed) || len(closed) != 1 || closed[0] != 2 {
		t.Fatal("lost the drain failure or closed the retiring pool twice", err, closed)
	}
	if err := factory.Close(); err != nil || len(closed) != 2 || closed[1] != 1 {
		t.Fatal("did not retry cleanup of the failed drain", err, closed)
	}
}
