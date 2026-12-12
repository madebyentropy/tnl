package daemon

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	systemnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

type binaryPortOwner struct {
	port    uint32
	pid     int32
	scope   string
	state   string
	process string
}

// failed fixed-port binds need ownership evidence before the test process exits.
// never collect command lines, environment, remote addresses, or executable paths.
func logBinaryPortOwners(t *testing.T, network, address string) {
	t.Helper()
	_, value, err := net.SplitHostPort(address)
	port, portErr := strconv.ParseUint(value, 10, 16)
	if err != nil || portErr != nil || port == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	connections, err := systemnet.ConnectionsWithContext(ctx, network)
	if err != nil {
		t.Logf("binary port ownership port=%d available=false", port)
		return
	}
	owners, truncated := binaryPortOwnerFacts(connections, uint32(port), func(pid int32) string {
		owner, err := process.NewProcessWithContext(ctx, pid)
		if err != nil {
			return ""
		}
		name, _ := owner.NameWithContext(ctx)
		return name
	})
	t.Logf("binary port ownership port=%d matches=%d truncated=%t", port, len(owners), truncated)
	for _, owner := range owners {
		t.Logf("binary port owner port=%d address_scope=%s state=%s pid=%d process=%s",
			owner.port, owner.scope, owner.state, owner.pid, owner.process)
	}
}

func binaryPortOwnerFacts(connections []systemnet.ConnectionStat, port uint32, name func(int32) string) ([]binaryPortOwner, bool) {
	var owners []binaryPortOwner
	// active listeners come first; a large TIME_WAIT inventory cannot hide them.
	for _, listening := range []bool{true, false} {
		for _, connection := range connections {
			if connection.Laddr.Port != port || (connection.Status == "LISTEN") != listening {
				continue
			}
			if len(owners) == 16 {
				return owners, true
			}
			owner := binaryPortOwner{port: port, pid: connection.Pid, scope: "other", state: "unknown", process: "unknown"}
			if address, err := netip.ParseAddr(connection.Laddr.IP); err == nil {
				switch {
				case address.Unmap().IsUnspecified():
					owner.scope = "wildcard"
				case address.Unmap().IsLoopback():
					owner.scope = "loopback"
				}
			}
			switch connection.Status {
			case "LISTEN", "ESTABLISHED", "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "LAST_ACK", "CLOSING", "CLOSE", "NONE":
				owner.state = connection.Status
			}
			if owner.pid > 0 {
				owner.process = binaryProcessLabel(name(owner.pid))
			}
			owners = append(owners, owner)
		}
	}
	return owners, false
}

func binaryProcessLabel(name string) string {
	switch name {
	case "tnl", "tnld", "pebble", "daemon.test", "0.test", "docker-proxy", "node", "bun", "nginx", "apache2", "caddy", "python", "python3":
		return name
	default:
		return "unknown"
	}
}

func TestBinaryPortOwnerFactsBoundAndRedactProcessEvidence(t *testing.T) {
	connections := []systemnet.ConnectionStat{
		{Laddr: systemnet.Addr{IP: "127.0.0.1", Port: 8445}, Raddr: systemnet.Addr{IP: "private-remote", Port: 443}, Pid: 99},
		{Laddr: systemnet.Addr{IP: "127.0.0.2", Port: 443}, Status: "LISTEN", Pid: 1},
		{Laddr: systemnet.Addr{IP: "::", Port: 443}, Status: "TIME_WAIT"},
		{Laddr: systemnet.Addr{IP: "private-local", Port: 443}, Status: "private-state", Pid: 2},
	}
	names := 0
	owners, truncated := binaryPortOwnerFacts(connections, 443, func(pid int32) string {
		names++
		if pid == 1 {
			return "tnld"
		}
		return "/private/path --credential=private-material"
	})
	if truncated || len(owners) != 3 || names != 2 {
		t.Fatal("port evidence included a remote-only match or inspected an absent process")
	}
	expected := []binaryPortOwner{
		{port: 443, pid: 1, scope: "loopback", state: "LISTEN", process: "tnld"},
		{port: 443, scope: "wildcard", state: "TIME_WAIT", process: "unknown"},
		{port: 443, pid: 2, scope: "other", state: "unknown", process: "unknown"},
	}
	for i := range owners {
		if owners[i] != expected[i] {
			t.Fatal("port evidence lost ownership or exposed unvalidated process facts")
		}
	}
	connections = make([]systemnet.ConnectionStat, 100)
	for i := range connections {
		connections[i].Laddr.Port, connections[i].Pid = 443, 1
	}
	names = 0
	owners, truncated = binaryPortOwnerFacts(connections, 443, func(int32) string { names++; return "daemon.test" })
	if !truncated || len(owners) != 16 || names != 16 {
		t.Fatal("failed-bind evidence exceeded its fixed output and process-inspection bounds")
	}
	connections = append(connections, systemnet.ConnectionStat{Laddr: systemnet.Addr{IP: "127.0.0.2", Port: 443}, Status: "LISTEN", Pid: 17})
	owners, truncated = binaryPortOwnerFacts(connections, 443, func(int32) string { return "" })
	if !truncated || owners[0].pid != 17 || owners[0].state != "LISTEN" {
		t.Fatal("a full non-listening socket inventory hid the active listener")
	}
}
