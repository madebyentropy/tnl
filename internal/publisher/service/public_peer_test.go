package service

import (
	"context"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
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

func TestPublicPeerRepeatedDelegationDoesNotExtendItsOriginalDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	peer := &publicPeer{ctx: ctx}
	authority := tunnelv1.VisitorSourceAuthority{ValidUntil: time.Now().Add(time.Minute).Unix(), MAC: make([]byte, 32)}
	peer.updateAuthorityLocked(authority, time.Now())
	original := peer.until
	// a later clock observation can be more conservative about server time;
	// receiving the same signed delegation still cannot buy another second.
	peer.updateAuthorityLocked(authority, time.Now().Add(-time.Second))
	if !peer.until.Equal(original) {
		t.Fatal("replayed delegation extended the peer deadline", peer.until.Sub(original))
	}
}
