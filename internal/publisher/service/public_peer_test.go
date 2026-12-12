package service

import (
	"testing"
	"time"
)

func TestPublicPeerAuthorityUsesServingObservationWithoutHTTPPolicy(t *testing.T) {
	_, bound, _, _ := privateFixture(t, "127.0.0.1:1")
	if now := bound.peerAuthorityTime(); !now.IsZero() {
		t.Fatal("peer invented control time before serving confirmation")
	}
	started := time.Now().Add(-time.Second)
	observed := started.Add(time.Hour)
	bound.mu.Lock()
	bound.authorityObservedAt, bound.authorityStartedAt = observed, started
	bound.mu.Unlock()
	now := bound.peerAuthorityTime()
	if now.Before(observed.Add(time.Second)) || now.After(observed.Add(2*time.Second)) {
		t.Fatal("peer used local wall time as control time", now)
	}
}
