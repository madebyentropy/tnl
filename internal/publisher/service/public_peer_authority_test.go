package service

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerDelegationRetainsClockEvidenceAcrossAuthorities(t *testing.T) {
	for _, change := range []string{"same-authority", "interleaved", "same-expiry", "expired"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &publicPeer{ctx: t.Context()}
				now := time.Now()
				a := tunnelv1.VisitorSourceAuthority{ValidUntil: now.Add(30 * time.Second).Unix(), MAC: make([]byte, 32)}
				b := a
				b.MAC = make([]byte, 32)
				if change != "same-authority" {
					b.MAC[0] = 1
				}
				p.updateAuthorityLocked(a, now)
				original := p.until
				time.Sleep(2 * time.Second)
				if change == "interleaved" {
					b.ValidUntil += 10
				}
				p.updateAuthorityLocked(b, time.Now().Add(-time.Second))
				if change != "interleaved" && !p.until.Equal(original) {
					t.Fatal("same signed expiry changed its exact deadline", p.until.Sub(original))
				}
				if change == "expired" {
					time.Sleep(30 * time.Second)
				}
				p.updateAuthorityLocked(a, now.Add(-time.Second))
				if !p.until.Equal(original) {
					t.Fatal("replayed delegation changed its exact deadline", p.until.Sub(original))
				}
				if change == "expired" && p.until.After(time.Now()) {
					t.Fatal("replayed delegation revived expired authority")
				}
			})
		})
	}
}

func TestPublicPeerLaterDelegationAdvancesOnlyBySignedExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &publicPeer{ctx: t.Context()}
		start := time.Now()
		// control and local clocks need not have the same wall time.
		control := start.Add(time.Hour)
		authority := tunnelv1.VisitorSourceAuthority{ValidUntil: control.Add(30 * time.Second).Unix(), MAC: make([]byte, 32)}
		p.updateAuthorityLocked(authority, control)
		original := p.until
		if !original.Equal(start.Add(30 * time.Second)) {
			t.Fatal("delegation used local wall time as control time", original.Sub(start))
		}
		for step := range 3 {
			time.Sleep(5 * time.Second)
			authority.ValidUntil += 10
			authority.MAC[0]++
			// every new signed expiry is valid, but the observation lags
			// the accepted control clock and must not restart its lifetime.
			p.updateAuthorityLocked(authority, control.Add(-time.Second))
			want := original.Add(time.Duration(step+1) * 10 * time.Second)
			if !p.until.Equal(want) {
				t.Fatal("later signed expiry lost or gained lifetime", p.until.Sub(want))
			}
		}
	})
}

func TestPublicPeerDelegationRetainsForwardClockEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &publicPeer{ctx: t.Context()}
		start := time.Now()
		control := start.Add(-time.Hour)
		authority := tunnelv1.VisitorSourceAuthority{ValidUntil: control.Add(30 * time.Second).Unix(), MAC: make([]byte, 32)}
		p.updateAuthorityLocked(authority, control)
		time.Sleep(5 * time.Second)
		p.updateAuthorityLocked(authority, control.Add(10*time.Second))
		earlier := start.Add(25 * time.Second)
		if !p.until.Equal(earlier) {
			t.Fatal("forward control observation did not shorten the deadline", p.until.Sub(earlier))
		}
		time.Sleep(5 * time.Second)
		authority.MAC[0]++
		p.updateAuthorityLocked(authority, control.Add(10*time.Second))
		if !p.until.Equal(earlier) {
			t.Fatal("repeated observation discarded local elapsed time", p.until.Sub(earlier))
		}
		authority.ValidUntil += 10
		authority.MAC[0]++
		p.updateAuthorityLocked(authority, control)
		if !p.until.Equal(earlier.Add(10 * time.Second)) {
			t.Fatal("new expiry discarded the stronger clock evidence", p.until.Sub(earlier))
		}
	})
}
