package daemon

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/tcpport"
)

func ingressTestListener(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener.(*net.TCPListener)
}

func TestIngressBindsExactServiceInventory(t *testing.T) {
	// hold both sockets until handoff so the primary cannot take the service port.
	service := ingressTestListener(t)
	primary := ingressTestListener(t)
	address := service.Addr().String()
	port := service.Addr().(*net.TCPAddr).Port
	listener, err := bindIngressPorts(primary, []tcpport.Range{{First: port, Last: port}}, func(network, addr string) (net.Listener, error) {
		if network != "tcp" || addr != address {
			t.Fatalf("bind = %s %s, want tcp %s", network, addr, address)
		}
		return service, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if listener.Addr().String() != primary.Addr().String() || len(listener.(*ingressListeners).listeners) != 2 {
		t.Fatal("expected the primary and exactly one service listener")
	}
	// server-first traffic must be accepted without a ClientHello or any byte.
	client, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	if accepted.LocalAddr().String() != address {
		t.Fatalf("destination = %s", accepted.LocalAddr())
	}
	if _, err := accepted.Write([]byte("greeting")); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	var response [8]byte
	if n, err := client.Read(response[:]); err != nil || string(response[:n]) != "greeting" {
		t.Fatalf("server-first reply = %q, %v", response[:n], err)
	}
	_ = listener.Close()
	if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed accept = %v", err)
	}
	for _, socket := range listener.(*ingressListeners).listeners {
		if err := socket.(*net.TCPListener).SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatal("drained service socket remained open", err)
		}
	}
}

func TestIngressInventoryBindFailureClosesPrimary(t *testing.T) {
	occupied := ingressTestListener(t)
	port := occupied.Addr().(*net.TCPAddr).Port
	primary := ingressTestListener(t)
	if listener, err := bindIngressPorts(primary, []tcpport.Range{{First: port, Last: port}}, net.Listen); err == nil {
		_ = listener.Close()
		t.Fatal("occupied inventory was accepted")
	}
	if err := primary.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("primary leaked on bind failure: %v", err)
	}
}
