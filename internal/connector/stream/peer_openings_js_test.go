package stream

import (
	"context"
	"encoding/base64"
	"errors"
	"syscall/js"
	"testing"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func portableOpeningOwner(t *testing.T) *connectorConnection {
	t.Helper()
	p := newConnectorDeadlineOwner(t)
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p.config.MaxConnections = 64
	p.signer = Signer{
		Subject: tunnelv1.VisitorSubject{Kind: tunnelv1.VisitorRegisteredKey,
			GrantID: connectorID(t, opaqueid.PublisherGrantPrefix), KeyID: connectorID(t, opaqueid.PublisherIdentityKeyPrefix)},
		PublicKey: public,
		Sign:      func(message []byte) ([]byte, error) { return publisherproof.SignMessage(private, message) },
	}
	p.openings = nil
	return p
}

func TestConnectorOpeningsObserveHostCancellation(t *testing.T) {
	ctx, stop := context.WithCancelCause(t.Context())
	defer stop(nil)
	aborted := errors.New("host aborted preparation")
	cancel := js.FuncOf(func(js.Value, []js.Value) any {
		stop(aborted)
		return nil
	})
	defer cancel.Release()
	var timer js.Value
	p := portableOpeningOwner(t)
	sign, signed := p.signer.Sign, 0
	p.signer.Sign = func(message []byte) ([]byte, error) {
		signed++
		if signed == 1 {
			// a host abort, like a WebSocket event, cannot run until Go
			// returns to the JavaScript event loop.
			timer = js.Global().Call("setTimeout", cancel, 0)
		}
		return sign(message)
	}
	err := p.fillOpenings(ctx)
	js.Global().Call("clearTimeout", timer)
	if !errors.Is(err, aborted) || len(p.openings) != 0 || signed == p.config.MaxConnections {
		t.Fatalf("host abort queued on first proof: signed=%d ready=%d err=%v", signed, len(p.openings), err)
	}
}

func TestConnectorOpeningsKeepFullSignedPool(t *testing.T) {
	p := portableOpeningOwner(t)
	if err := p.fillOpenings(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(p.openings) != p.config.MaxConnections {
		t.Fatal("incomplete opening pool", len(p.openings))
	}
	seen := make(map[string]bool)
	for _, opening := range p.openings {
		entry := opening.entry
		message, err := tunnelv1.ConnectorPeerProofMessage(entry, nil)
		signature, decodeErr := base64.RawURLEncoding.Strict().DecodeString(entry.Permission.Signature)
		if err != nil || decodeErr != nil || !p.signer.Subject.VerifySignature(p.signer.PublicKey, message, signature) ||
			seen[entry.VisitorConnectionID] || entry.Permission.Token != p.permission.VisitorToken || !opening.until.Equal(p.permission.ExpiresAt) {
			t.Fatal("invalid, repeated or stale opening")
		}
		seen[entry.VisitorConnectionID] = true
	}
}
