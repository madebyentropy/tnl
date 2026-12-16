package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerCarrierPropagatesOnlyCleanUnsupportedProbe(t *testing.T) {
	for _, outcome := range []string{"unsupported", "cleanup", "EOF", "timeout", "authority", "post-probe invalid header"} {
		t.Run(outcome, func(t *testing.T) {
			f := newServicePeerCleanupFixture(t)
			var replies bytes.Buffer
			code := tunnelv1.InvalidMessage
			if outcome == "post-probe invalid header" {
				if err := tunnelv1.WriteReturnFrame(&replies, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
					t.Fatal(err)
				}
			}
			if outcome == "authority" {
				code = tunnelv1.Unauthenticated
			}
			if outcome != "EOF" && outcome != "timeout" {
				if err := tunnelv1.WriteReturnFrame(&replies, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: code}); err != nil {
					t.Fatal(err)
				}
			}
			f.publisher.prefix = bytes.NewReader(replies.Bytes())
			f.publisher.readErr = io.EOF
			if outcome == "timeout" {
				f.publisher.readErr = context.DeadlineExceeded
			}
			f.publisher.finishRead()
			independent := errors.New("unsupported probe physical close failed")
			if outcome == "cleanup" {
				f.publisher.closeErr = independent
			}
			incoming, response := decodeServicePeerCommand(t, f, f.request.Header)
			err := f.acceptor.forwardPeerCarrier(f.ctx, incoming, f.packets)
			want := tunnelv1.Unavailable
			if outcome == "unsupported" {
				want = tunnelv1.ServicePeerUnsupported
			}
			assertServicePeerCommandReply(t, response, want)
			if err == nil || outcome == "cleanup" && !errors.Is(err, independent) {
				t.Fatal("publisher probe lost its failure or cleanup", err)
			}
			if len(f.acceptor.peers) != 0 || len(f.acceptor.streams) != 0 {
				t.Fatal("rejected capability installed a carrier or reserved application capacity")
			}
		})
	}
}

func TestPublisherOpenKindPreservesDrainingRejection(t *testing.T) {
	for _, test := range []struct {
		name string
		kind publisherOpenKind
		code tunnelv1.ErrorCode
	}{
		{"visitor", publisherVisitorOpen, tunnelv1.DrainingPublisherConnection},
		{"peer connection", publisherPeerOpen, tunnelv1.Unavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, closed := range []bool{false, true} {
				paths := newStreamLifetime(nil)
				paths.draining.Store(true)
				paths.closed = closed
				connection := &serviceConnection{paths: paths}
				stream, accepted, code, err := connection.openForwarding(t.Context(), tunnelv1.ServiceForwardingHeader{}, test.kind)
				if stream != nil || accepted || code != test.code || err != nil || paths.opening != 0 || len(paths.streams) != 0 {
					t.Fatal("publisher admission changed its rejection contract or charged an unopened stream")
				}
			}
		})
	}
}
