package state

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
)

func TestIntegrationHostedAdoptionUsesReadyRunsAndExactInternalExclusions(t *testing.T) {
	f := newServicePublicationFixture(t)
	ctx := t.Context()
	var issuer, subject string
	if err := f.database.pool.QueryRow(ctx, `SELECT issuer,subject FROM control.identities WHERE id=$1`, f.actor(t)).Scan(&issuer, &subject); err != nil {
		t.Fatal(err)
	}
	read := func(subjects, teams, publishers []string, at time.Time) observability.HostedAdoptionSnapshot {
		t.Helper()
		snapshot, err := f.database.ReadHostedAdoption(ctx, issuer, subjects, teams, publishers, at)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	if snapshot := read(nil, nil, nil, f.now); snapshot.Month != 0 {
		t.Fatal("preparing or starting a run counted as verified readiness", snapshot)
	}
	installPrivateTestCertificate(t, f.database, f.prepared, f.run, f.now)
	f.readyConnections(t, f.now)
	at := f.now.Add(time.Second)
	if snapshot := read(nil, nil, nil, at); snapshot.Today != 1 || snapshot.Week != 1 || snapshot.Month != 1 {
		t.Fatal("ready account not counted once", snapshot)
	}
	for _, excluded := range []struct{ subjects, teams, publishers []string }{
		{subjects: []string{subject}},
		{teams: []string{f.service.TeamID}},
		{publishers: []string{f.publisher.ID}},
	} {
		if snapshot := read(excluded.subjects, excluded.teams, excluded.publishers, at); snapshot.Month != 0 {
			t.Fatal("an explicit internal scope leaked into external account counts", snapshot)
		}
	}
	snapshot, err := f.database.ReadHostedAdoption(ctx, "https://different-issuer.example.test", nil, nil, nil, at)
	if err != nil || snapshot.Month != 0 {
		t.Fatal("a different issuer's account entered the hosted cohort", snapshot, err)
	}
	if err := f.database.CloseServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, at); err != nil {
		t.Fatal(err)
	}
	f.start(t, "second", at)
	installPrivateTestCertificate(t, f.database, f.prepared, f.run, at)
	f.readyConnections(t, at)
	if snapshot := read(nil, nil, nil, at.Add(time.Second)); snapshot.Today != 1 || snapshot.Month != 1 {
		t.Fatal("multiple successful runs multiplied one account", snapshot)
	}
	// a continuing run counts in today's window even when it first became ready
	// before that window; a prepared run never acquires this lifetime.
	if _, err := f.database.pool.Exec(ctx, `UPDATE control.service_runs SET ready_at=$2,serving_until=$3,publisher_expires_at=$3 WHERE id=$1`,
		f.run.RunID, at.Add(-40*24*time.Hour), at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if snapshot := read(nil, nil, nil, at); snapshot.Today != 1 {
		t.Fatal("a continuing ready run disappeared from active accounts", snapshot)
	}
	if snapshot := read(nil, nil, nil, at.Add(2*24*time.Hour)); snapshot.Today != 0 || snapshot.Week != 1 || snapshot.Month != 1 {
		t.Fatal("expired activity did not respect calendar-day windows", snapshot)
	}
	if snapshot := read(nil, nil, nil, at.Add(31*24*time.Hour)); snapshot.Month != 0 {
		t.Fatal("activity older than the thirty-day window still counted", snapshot)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = f.database.ReadHostedAdoption(canceled, issuer, nil, nil, nil, at)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("sampling failure lost its original cause", err)
	}
	reason, definition, ok := failure.Describe(err)
	if !ok || reason != failure.ServerWorkerFailed || definition.Retry != failure.RetryLater || definition.Class != failure.Unavailable {
		t.Fatal("sampling failure lost its classification or retry policy", err)
	}
}
