package ingress

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type sharedDeadlineForwarder struct {
	open func(context.Context, tunnelv1.ServiceForwardingHeader) (net.Conn, error)
}

func (f sharedDeadlineForwarder) OpenService(ctx context.Context, _ ingressv1.ServiceRelay, h tunnelv1.ServiceForwardingHeader, _ func(context.Context) error) (net.Conn, error) {
	return f.open(ctx, h)
}

func TestSharedPeerAdmissionSpendsOverallDeadlineAndFallbackKeepsRelayBudget(t *testing.T) {
	for _, shared := range []bool{false, true} {
		for _, unsupported := range []bool{false, true} {
			if unsupported && !shared {
				continue
			}
			t.Run(map[bool]string{false: "ordinary", true: "shared"}[shared]+map[bool]string{false: "", true: "-unsupported"}[unsupported], func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				attempt, stop := context.WithTimeout(ctx, 250*time.Millisecond)
				defer stop()
				overall, _ := ctx.Deadline()
				alternate, _ := attempt.Deadline()
				cause := errors.New("opening stopped before visitor bytes")
				calls := 0
				server := &Server{config: Config{SharedPeerDelivery: shared, Forwarder: sharedDeadlineForwarder{open: func(call context.Context, h tunnelv1.ServiceForwardingHeader) (net.Conn, error) {
					calls++
					want := alternate
					if shared && calls == 1 {
						want = overall
					}
					got, _ := call.Deadline()
					if !got.Equal(want) {
						t.Errorf("wrong opening budget: got %s want %s", got, want)
					}
					if calls == 1 && unsupported {
						return nil, errSharedPeerUnsupported
					}
					if calls == 2 && h.Peer != nil {
						t.Error("ordinary fallback retained peer bootstrap")
					}
					return nil, cause
				}}}}
				relay, header := restorationPoolTuple(t, "127.0.0.1:1234", "relay.example")
				header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example"}
				connection, err := server.openPrivateRelay(ctx, attempt, relay, header, nil, nil, overall, nil)
				if connection != nil || !errors.Is(err, cause) {
					t.Fatal("opening changed failure", err)
				}
				want := 1
				if unsupported {
					want = 2
				}
				if calls != want {
					t.Fatal("unexpected opening count", calls)
				}
			})
		}
	}
}
