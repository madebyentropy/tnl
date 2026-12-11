package state

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestPublicationAdmissionBounds(t *testing.T) {
	for _, test := range []struct {
		connections int32
		active, all int
	}{{1, 1, 64}, {2, 1, 128}, {3, 1, 192}, {8, 6, 512}} {
		a := newPublicationAdmission(test.connections)
		if a.concurrency != test.active || a.capacity != test.all {
			t.Fatal("admission did not retain the configured pool budget", test)
		}
	}
}

func TestPublicationAdmissionConfiguration(t *testing.T) {
	for _, connections := range []int32{8, 16, 32} {
		limits := PublicationAdmissionConfig{Active: 6, Outstanding: 512}
		a, err := limits.admission(connections)
		if err != nil || a.concurrency != 6 || a.capacity != 512 {
			t.Fatal("connection capacity changed explicit work limits", connections, a, err)
		}
		defaults, err := (PublicationAdmissionConfig{}).admission(connections)
		if err != nil || defaults.concurrency != int(connections)-2 || defaults.capacity != int(connections)*64 {
			t.Fatal("omitted limits changed existing pool-derived behavior", connections, defaults, err)
		}
	}
	for _, limits := range []PublicationAdmissionConfig{
		{Active: -1, Outstanding: 512},
		{Active: 0, Outstanding: 512},
		{Active: 6, Outstanding: 0},
		{Active: 6, Outstanding: 5},
		{Active: 7, Outstanding: 512},
	} {
		if a, err := limits.admission(8); err == nil || a != nil {
			t.Fatal("invalid admission limits were accepted", limits, a, err)
		}
	}
	for _, connections := range []int32{1, 2, 3} {
		a, err := (PublicationAdmissionConfig{Active: 1, Outstanding: 1}).admission(connections)
		if err != nil || a.concurrency != 1 || a.capacity != 1 {
			t.Fatal("small pool could not retain one active call", connections, a, err)
		}
	}
}

func TestPublicationAdmissionKeyOrderAndIndependentProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newPublicationAdmission(4)
		a.capacity = 4
		key := sha256.Sum256([]byte("hot key"))
		hold, err := a.acquire(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		defer hold()
		queue := func() chan func() {
			done := make(chan func(), 1)
			go func() {
				release, err := a.acquire(t.Context(), key)
				if err != nil {
					t.Error(err)
				}
				done <- release
			}()
			synctest.Wait()
			return done
		}
		first, second := queue(), queue()
		independent, err := a.acquire(t.Context(), sha256.Sum256([]byte("independent")))
		if err != nil {
			t.Fatal("hot-key waiters consumed independent concurrency", err)
		}
		if release, err := a.acquire(t.Context(), sha256.Sum256([]byte("excess"))); release != nil || err != ErrPublicationAdmissionFull {
			t.Fatal("admission exceeded its active plus queued bound", err)
		}
		independent()
		if len(a.active) != 1 || len(a.pending) != 2 {
			t.Fatal("queued hot keys occupied concurrency slots")
		}
		hold()
		synctest.Wait()
		releaseFirst := <-first
		select {
		case <-second:
			t.Fatal("same-key callers bypassed arrival order")
		default:
		}
		releaseFirst()
		synctest.Wait()
		releaseSecond := <-second
		releaseFirst()
		if len(a.active) != 1 {
			t.Fatal("duplicate release retired another caller's admission")
		}
		releaseSecond()
		if len(a.active) != 0 || len(a.pending) != 0 {
			t.Fatal("finished callers retained queue memory")
		}
	})
}

func TestPublicationAdmissionCancellationAndOriginalClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newPublicationAdmission(3)
		key := sha256.Sum256([]byte("key"))
		hold, err := a.acquire(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		defer hold()
		for _, deadline := range []bool{false, true} {
			cause := errors.New("caller stopped waiting")
			call, cancel := context.WithCancelCause(t.Context())
			clock := newAuthorizationClock(time.Now())
			done := make(chan error, 1)
			go func() {
				release, err := a.acquire(call, key)
				if release != nil {
					release()
				}
				done <- err
			}()
			synctest.Wait()
			if len(a.pending) != 1 || len(a.active) != 1 {
				t.Fatal("waiter acquired a slot before its predecessor finished")
			}
			time.Sleep(time.Second)
			if !clock.current().Equal(clock.entered.Add(time.Second)) {
				t.Fatal("admission wait was omitted from the authorization clock")
			}
			if deadline {
				cause = context.DeadlineExceeded
			}
			cancel(cause)
			synctest.Wait()
			if err := <-done; err != cause {
				t.Fatal("admission lost the caller's original cause", err)
			}
			if len(a.active) != 1 || len(a.pending) != 0 {
				t.Fatal("canceled waiter consumed memory or released active work")
			}
		}
	})
}

func TestPublicationAdmissionCancelRacesHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for range 100 {
			a := newPublicationAdmission(3)
			key := sha256.Sum256([]byte("key"))
			hold, err := a.acquire(t.Context(), key)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				release, err := a.acquire(ctx, key)
				if release != nil {
					release()
				}
				done <- err
			}()
			synctest.Wait()
			go hold()
			go cancel()
			synctest.Wait()
			if err := <-done; err != nil && err != context.Canceled {
				t.Fatal(err)
			}
			if len(a.active) != 0 || len(a.pending) != 0 {
				t.Fatal("handoff raced cancellation and leaked admission")
			}
		}
	})
}

func TestPublicationAdmissionRefusesBeforePoolAcquisition(t *testing.T) {
	a := newPublicationAdmission(3)
	a.capacity = 1
	hold, err := a.acquire(t.Context(), sha256.Sum256([]byte("occupied")))
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	// a nil pool proves every selected operation refuses before SQL acquisition.
	d := &Database{publicationAdmission: a, activity: new(queryActivity)}
	metrics := observability.New("control")
	defer metrics.Shutdown(context.Background())
	d.activity.metrics.Store(metrics)
	service, run := mustOpaqueID(t, opaqueid.ServicePrefix), mustOpaqueID(t, opaqueid.ServiceRunPrefix)
	publisher := PublisherIdentity{
		ID: mustOpaqueID(t, opaqueid.PublisherIdentityPrefix), GrantID: mustOpaqueID(t, opaqueid.PublisherGrantPrefix),
		KeyID: mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix), Scope: PublisherScope{Kind: "service", ServiceID: service},
	}
	token, _, err := credentials.NewServiceRunToken()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for name, call := range map[string]func() error{
		"prepare": func() error {
			_, err := d.PrepareServiceRun(t.Context(), service, publisher, "request", now, ServiceRunRequest{})
			return err
		},
		"start": func() error {
			_, err := d.StartServiceRun(t.Context(), service, run, 1, publisher, now)
			return err
		},
		"close": func() error { return d.CloseServiceRun(t.Context(), service, run, token.String(), now) },
		"enrollment": func() error {
			_, err := d.RedeemDeploymentPublisherEnrollment(t.Context(),
				mustOpaqueID(t, opaqueid.PublisherEnrollmentPrefix)+".secret", make(publisherproof.PublicKey, publisherproof.PublicKeySize), now)
			return err
		},
		"enrollment_create": func() error {
			_, err := d.CreateDeploymentPublisherEnrollment(t.Context(), CreateDeploymentPublisherEnrollmentRequest{
				DeploymentScope: DeploymentScope{TeamID: "team", ProjectKey: "project", ActorID: "actor"},
				Selector:        "production", Services: []string{"web"}, MaxMembers: 1, Lifetime: time.Minute,
				IdempotencyKey: "create", Now: now,
			})
			return err
		},
		"renew": func() error {
			_, err := d.HeartbeatServiceRun(t.Context(), service, run, token.String(), now,
				ServiceRunHealth{Healthy: true, StreamCapacity: 64})
			return err
		},
		"revoke_identity": func() error {
			return d.RevokePublisherIdentity(t.Context(), "team", publisher.ID, "actor", now)
		},
		"revoke_grant": func() error {
			return d.RevokePublisherGrant(t.Context(), "team", publisher.ID, publisher.GrantID, "actor", now)
		},
		"revoke_deployment": func() error {
			return d.RevokeDeploymentPublisher(t.Context(),
				DeploymentScope{TeamID: "team", ProjectKey: "project", ActorID: "actor"}, "production", publisher.ID, now)
		},
		"audit": func() error {
			_, err := d.IngestServiceRunObservations(t.Context(), service, run, token.String(), 1,
				serviceaudit.Batch{Events: []serviceaudit.Observation{{
					EventID: serviceaudit.NewID(), ServiceKind: "service", ServiceID: service, RunID: run, RunNumber: 1,
					EventType: "http.decision", Outcome: "allowed", SourceIP: "192.0.2.10", OccurredAt: now,
					VisitorConnectionID: mustOpaqueID(t, opaqueid.VisitorConnectionPrefix),
				}}}, now)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err != ErrPublicationAdmissionFull || !IsUnavailable(err) {
				t.Fatal("selected operation did not refuse before pool acquisition", err)
			}
		})
	}
	families := exportedDurationMetrics(t, metrics)
	for kind, count := range map[string]uint64{
		"prepare": 1, "start": 1, "close": 1, "enrollment": 1, "audit": 1,
		"renew": 1, "enrollment_create": 1, "revoke": 3,
	} {
		assertDurationCount(t, families, "tnl_control_publication_admission_duration_seconds", kind, "rejected", count)
	}
}
