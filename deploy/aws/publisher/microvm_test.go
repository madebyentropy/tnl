package main

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestIdleStartsAfterLastPhysicalClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := newIdleGate()
		withdraw := make(chan time.Time, 1)
		go gate.wait(t.Context(), time.Minute, time.Now().Add(8*time.Hour), withdraw)
		time.Sleep(55 * time.Second)
		first, err := gate.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		last, err := gate.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		first()
		first()
		time.Sleep(2 * time.Hour)
		last()
		time.Sleep(55 * time.Second)
		gate.activity()
		quiet := time.Now()
		if deadline := <-withdraw; time.Since(quiet) != time.Minute || time.Until(deadline) != time.Minute {
			t.Fatal("idle shutdown interrupted a connection or pending work")
		}
		if _, err := gate.Acquire(t.Context()); err == nil {
			t.Fatal("accepted a stale admission")
		}
	})
}

func TestVMWithdrawsBeforeLifetimeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := newIdleGate()
		withdraw := make(chan time.Time, 1)
		finish := time.Now().Add(8*time.Hour - time.Minute)
		release, err := gate.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		go gate.wait(t.Context(), time.Minute, finish, withdraw)
		if until := <-withdraw; !until.Equal(finish) || time.Until(until) != time.Minute {
			t.Fatal("insufficient drain window", until)
		}
	})
}
