package daemon

import (
	"context"
	"net"
	"testing"

	"github.com/madebyentropy/tnl/internal/failure"
)

func restartRebindingRelay(t *testing.T, f *privateSeparatedFixture, id string) {
	t.Helper()
	resume := stopRebindingRelay(t, f, id)
	resume()
}

// stopRebindingRelay keeps a real relay absent until the caller releases repair.
// connector and public-peer compositions share the same physical process fault.
func stopRebindingRelay(t *testing.T, f *privateSeparatedFixture, id string) func() {
	t.Helper()
	previous := f.relayProcesses[id]
	if previous == nil {
		t.Fatal("missing selected relay process", id)
	}
	tcpAddress := previous.process.relays[0].tcpListener.Addr().String()
	if err := previous.stop(); err != nil && !failure.Only(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	settings := previous.settings
	return func() {
		internal, err := net.Listen("tcp", settings.internalAddress)
		if err != nil {
			t.Fatal(err)
		}
		settings.internalListener = internal
		f.owner.cleanupResource(t, func() { _ = internal.Close() })
		forwarding, err := net.ListenPacket("udp4", settings.internalAddress)
		if err != nil {
			t.Fatal(err)
		}
		settings.internalPacket = forwarding
		f.owner.cleanupResource(t, func() { _ = forwarding.Close() })
		tcp, err := net.Listen("tcp", tcpAddress)
		if err != nil {
			t.Fatal(err)
		}
		settings.tcpListener = tcp
		f.owner.cleanupResource(t, func() { _ = tcp.Close() })
		packet, err := net.ListenPacket("udp4", settings.udpListen)
		if err != nil {
			t.Fatal(err)
		}
		settings.udpPacket = packet
		f.owner.cleanupResource(t, func() { _ = packet.Close() })
		f.runFixtureRelay(t, settings)
	}
}
