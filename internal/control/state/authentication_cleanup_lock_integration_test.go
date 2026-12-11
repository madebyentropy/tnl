package state

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// deletion must skip even a key-share holder. selecting with a weaker lock can
// succeed and then wait indefinitely when DELETE upgrades it.
func TestIntegrationAuthenticationCleanupSkipsReaders(t *testing.T) {
	for _, mode := range []string{"KEY SHARE", "SHARE", "NO KEY UPDATE", "UPDATE"} {
		t.Run(mode, func(t *testing.T) {
			f := newServicePublicationFixture(t)
			d, now := f.database, f.now
			enrollment := publisherEnrollment(t, d, serviceTestAuthority{TeamID: f.service.TeamID, ActingIdentityID: f.actor(t)},
				PublisherScope{TeamID: f.service.TeamID, Kind: "service", ServiceID: f.service.ID}, now)
			public, private, err := publisherproof.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			publisher, err := d.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, now)
			if err != nil {
				t.Fatal(err)
			}
			later := now.Add(time.Hour)
			// remove the fixture's expired OIDC exchange before measuring the
			// publisher tables; CleanupAuthentication also owns that batch.
			if _, err := d.CleanupAuthentication(t.Context(), later, 100); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				_ = publisherAccess(t, d, publisher, private, "", now)
			}
			_ = publisherAccess(t, d, publisher, private, "", later)
			other, err := Open(t.Context(), d.pool.Config().ConnString(), testStorageKey, "", d.managedURLMode)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			for _, table := range []string{"publisher_assertions", "publisher_access_tokens"} {
				// only test-owned constant identifiers and lock modes enter this SQL.
				if _, err := gate.Exec(ctx, `SELECT 1 FROM control.`+table+`
					WHERE publisher_identity_id=$1 AND expires_at<$2 ORDER BY expires_at LIMIT 1 FOR `+mode,
					publisher.ID, later); err != nil {
					t.Fatal(err)
				}
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			type result struct {
				count int64
				err   error
			}
			done := make(chan result, 2)
			start := make(chan struct{})
			for _, control := range []*Database{d, other} {
				workers.Go(func() {
					<-start
					call, stop := context.WithTimeout(ctx, 2*time.Second)
					defer stop()
					count, err := control.CleanupAuthentication(call, later, 1)
					done <- result{count, err}
				})
			}
			close(start)
			for range 2 {
				r := awaitIntegrationResult(t, ctx, done)
				if r.err != nil || r.count != 2 {
					t.Fatalf("independent cleanup did not delete one expired row per table: count=%d error=%v", r.count, r.err)
				}
			}
			check := func(expired int) {
				t.Helper()
				for _, table := range []string{"publisher_assertions", "publisher_access_tokens"} {
					var old, live int
					err := d.pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE expires_at<=$2),
						count(*) FILTER(WHERE expires_at>$2) FROM control.`+table+` WHERE publisher_identity_id=$1`,
						publisher.ID, later).Scan(&old, &live)
					if err != nil || old != expired || live != 1 {
						t.Fatalf("%s cleanup changed protected rows: expired=%d live=%d error=%v", table, old, live, err)
					}
				}
			}
			check(1)
			if count, err := d.CleanupAuthentication(ctx, later, 1); err != nil || count != 0 {
				t.Fatalf("cleanup did not skip the last locked rows: count=%d error=%v", count, err)
			}
			if err := gate.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if count, err := other.CleanupAuthentication(ctx, later, 1); err != nil || count != 2 {
				t.Fatalf("rollback did not release cleanup claims: count=%d error=%v", count, err)
			}
			check(0)
		})
	}
}
