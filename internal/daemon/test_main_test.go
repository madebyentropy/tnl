package daemon

import (
	"context"
	"net"
	"os"
	"sync/atomic"
	"testing"
)

type fixtureDNSAddress struct{ address string }

var directFixtureDNS atomic.Pointer[fixtureDNSAddress]

func TestMain(m *testing.M) {
	// net lookups can finish after their caller's cancellation. install one
	// resolver before any test starts; fixtures change only its atomic target.
	// never replace it during cleanup while those lookup workers may still read it.
	system := net.DefaultResolver
	dialer := &net.Dialer{Resolver: system}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if fixture := directFixtureDNS.Load(); fixture != nil {
			network, address = "udp4", fixture.address
		}
		return dialer.DialContext(ctx, network, address)
	}}
	os.Exit(m.Run())
}
