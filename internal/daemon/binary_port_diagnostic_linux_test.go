package daemon

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	systemnet "github.com/shirou/gopsutil/v4/net"
)

func TestBinaryPortOwnershipFindsReservedListener(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	connections, err := systemnet.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		t.Fatal("could not inspect the test's own reserved listener", err)
	}
	port := uint32(listener.Addr().(*net.TCPAddr).Port)
	owners, truncated := binaryPortOwnerFacts(connections, port, func(int32) string { return "daemon.test" })
	if truncated {
		t.Fatal("unexpectedly truncated ownership of one reserved listener")
	}
	for _, owner := range owners {
		if owner.pid == int32(os.Getpid()) && owner.scope == "loopback" && owner.state == "LISTEN" {
			return
		}
	}
	t.Fatal("port diagnostics did not identify the process holding the reserved listener")
}
