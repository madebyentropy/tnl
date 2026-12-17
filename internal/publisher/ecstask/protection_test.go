package ecstask

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

func TestProtectionAcrossServicesAndConcurrentClear(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		requests := make(chan bool, 8)
		confirm := make(chan struct{})
		p := newProtection(func(call context.Context, enable bool) (time.Time, error) {
			requests <- enable
			select {
			case <-confirm:
				return time.Now().Add(protectionDuration), nil
			case <-call.Done():
				return time.Time{}, call.Err()
			}
		})
		done := make(chan error, 1)
		go func() { done <- p.Run(ctx) }()
		visitors := make(chan func(), 3)
		visit := func() {
			release, err := p.Acquire(ctx)
			if err != nil {
				if ctx.Err() == nil {
					t.Error(err)
				}
				return
			}
			visitors <- release
		}
		go visit()
		go visit()
		synctest.Wait()
		if len(visitors) != 0 || len(requests) != 1 || !<-requests {
			t.Fatal("first visitors did not wait for one protection confirmation")
		}
		if peak, ok := p.TakePeak(); !ok || peak != 2 {
			t.Fatal("pending admissions reported as idle", peak, ok)
		}
		confirm <- struct{}{}
		first, second := <-visitors, <-visitors
		first()
		first()
		synctest.Wait()
		if len(requests) != 0 {
			t.Fatal("closing one visitor cleared protection for another service")
		}
		if peak, ok := p.TakePeak(); !ok || peak != 2 {
			t.Fatal("lost short visit between reports", peak, ok)
		}
		if peak, ok := p.TakePeak(); !ok || peak != 1 {
			t.Fatal("open idle socket did not carry over", peak, ok)
		}
		time.Sleep(protectionDuration - refreshBefore)
		synctest.Wait()
		if len(requests) != 1 || !<-requests {
			t.Fatal("long session did not renew protection")
		}
		confirm <- struct{}{}
		second()
		if <-requests {
			t.Fatal("last visitor did not clear protection")
		}
		go visit()
		synctest.Wait()
		if len(visitors) != 0 {
			t.Fatal("arrival used the previous confirmation during clear")
		}
		confirm <- struct{}{}
		if !<-requests {
			t.Fatal("new visitor needs a fresh confirmation")
		}
		confirm <- struct{}{}
		(<-visitors)()
		if <-requests {
			t.Fatal("expected clear")
		}
		confirm <- struct{}{}
		synctest.Wait()
		if peak, ok := p.TakePeak(); !ok || peak != 1 {
			t.Fatal("lost activity before final close", peak, ok)
		}
		if peak, ok := p.TakePeak(); !ok || peak != 0 {
			t.Fatal("quiet interval still reported activity", peak, ok)
		}
		stop()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, err := p.Acquire(t.Context()); !errors.Is(err, ErrProtection) {
			t.Fatal("retired task accepted work")
		}
	})
}

func TestProtectionWithdrawal(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"source revision blocked", errDeploymentBlocked},
		{"agent unavailable", ErrProtection},
	} {
		t.Run(tc.name, func(t *testing.T) { testProtectionWithdrawal(t, tc.err) })
	}
}

func testProtectionWithdrawal(t *testing.T, refusal error) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		var attempts, clears int
		p := newProtection(func(_ context.Context, enable bool) (time.Time, error) {
			if !enable {
				clears++
				return time.Time{}, nil
			}
			attempts++
			if attempts > 1 {
				return time.Time{}, refusal
			}
			return time.Now().Add(protectionDuration), nil
		})
		done := make(chan error, 1)
		go func() { done <- p.Run(ctx) }()
		release, err := p.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		expiry := time.Now().Add(protectionDuration)
		deadline := <-p.Withdrawal()
		if _, ok := p.TakePeak(); ok {
			t.Fatal("withdrawing task still reports capacity")
		}
		if time.Until(deadline) != drainDuration || deadline.After(expiry.Add(-operationTimeout)) {
			t.Fatal("last confirmed protection did not cover retirement", deadline, expiry)
		}
		synctest.Wait()
		atWithdrawal := attempts
		if refusal == errDeploymentBlocked && attempts != 2 || refusal == ErrProtection && (attempts < 3 || attempts > 40) {
			t.Fatal("unexpected renewal retry count", attempts)
		}
		if _, err := p.Acquire(ctx); !errors.Is(err, ErrProtection) {
			t.Fatal("accepted new work on the source revision", err)
		}
		time.Sleep(drainDuration)
		synctest.Wait()
		if attempts != atWithdrawal || clears != 0 {
			t.Fatal("blocked renewal retried or removed existing protection", attempts, clears)
		}
		release()
		synctest.Wait()
		stop()
		if err := <-done; err != nil || clears != 1 {
			t.Fatal("last visitor did not release protection", clears, err)
		}
	})
}

func TestAgentChecksConfirmation(t *testing.T) {
	until := time.Now().Add(protectionDuration).UTC().Truncate(time.Second)
	for _, test := range []struct {
		name string
		body string
		ok   bool
	}{
		{"failure", `{"failure":{"Reason":"TASK_NOT_VALID"}}`, false},
		{"blocked", `{"failure":{"Reason":"DEPLOYMENT_BLOCKED"}}`, false},
		{"disabled", `{"protection":{"TaskArn":"task","ProtectionEnabled":false}}`, false},
		{"missing", `{}`, false},
		{"enabled", fmt.Sprintf(`{"protection":{"TaskArn":"task","ProtectionEnabled":true,"ExpirationDate":%q}}`, until.Format(time.RFC3339)), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut {
					t.Error("expected agent update")
				}
				fmt.Fprint(w, test.body)
			}))
			defer server.Close()
			a := agent{client: server.Client(), endpoint: server.URL}
			confirmed, err := a.set(t.Context(), true)
			if errors.Is(err, errDeploymentBlocked) != (test.name == "blocked") {
				t.Fatal("misclassified deployment refusal", err)
			}
			if test.ok && (err != nil || !confirmed.Equal(until)) || !test.ok && !errors.Is(err, ErrProtection) {
				t.Fatal("unexpected agent result", confirmed, err)
			}
		})
	}
}
