package muxsession

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestRelayUDPTruncatedRecordDoesNotConsumeReplayPosition(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	left, right := newQUICPairWithConfig(t, config, config)
	client, server := left.(*quicSession).relay, right.(*quicSession).relay
	var ready [3]ipv4.Message
	for i, flags := range []int{unix.MSG_TRUNC, unix.MSG_CTRUNC, 0} {
		wire, err := client.writer.Seal(make([]byte, 1500), []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		ready[i] = ipv4.Message{Buffers: [][]byte{wire}, N: len(wire), Flags: flags, Addr: server.conn.RemoteAddr()}
	}
	if server.socket.DispatchReady(ready[:]) != 3 || server.in.Depth() != 1 {
		t.Fatal("truncated input crossed the dispatcher or hid a valid suffix")
	}
	ready[0].Flags, ready[1].Flags = 0, 0
	if server.socket.DispatchReady(ready[:]) != 3 || server.in.Depth() != 3 {
		t.Fatal("a truncation consumed replay state or a duplicate was accepted")
	}
}

func TestQUICWildcardListenerReplySource(t *testing.T) {
	// linux routes all of 127/8 locally, so this needs neither interface aliases
	// nor elevated privileges. exercise IPv4 on both IPv4-only and dual-stack sockets.
	for _, network := range []string{"udp4", "udp"} {
		for _, reserved := range []bool{false, true} {
			for _, pinned := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/reserved=%t/pinned=%t", network, reserved, pinned), func(t *testing.T) {
					serverTLS, clientTLS := testTLSConfigs(t)
					config := QUICConfig{UDPNetwork: network, Config: &quic.Config{EnableDatagrams: true}}
					if pinned {
						config.PinnedRemoteIPLimit = 4
					}
					var listener *QUICListener
					var err error
					if reserved {
						packet, listenErr := net.ListenPacket(network, ":0")
						if listenErr != nil {
							t.Fatal(listenErr)
						}
						listener, err = ListenQUICPacket(packet, serverTLS, config)
					} else {
						listener, err = ListenQUIC(":0", serverTLS, config)
					}
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = listener.Close() })
					local := listener.Addr().(*net.UDPAddr)
					if !local.IP.IsUnspecified() {
						t.Fatalf("listener did not bind a wildcard: %s", local)
					}
					clientTLS, err = transportTLSConfig(clientTLS, "relay.test", false)
					if err != nil {
						t.Fatal(err)
					}
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					t.Cleanup(cancel)
					var pairs [][2]Session
					for _, ip := range []string{"127.0.0.1", "127.0.0.2"} {
						remote := &net.UDPAddr{IP: net.ParseIP(ip), Port: local.Port}
						packet, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, remote)
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = packet.Close() })
						// a connected UDP socket discards replies from the wrong source IP,
						// enforcing the same address constraint as a stateful firewall or NAT.
						transport := &quic.Transport{Conn: connectedQUICPacketConn{packet}}
						var view relayPacketView
						t.Cleanup(func() { _ = transport.Close(); view.join() })
						connection, err := transport.Dial(ctx, remote, clientTLS, quicConnectorConfig(config.Config))
						if err != nil {
							t.Fatalf("connect to %s: %v", remote, err)
						}
						client, err := relaySession(connection, false, func() *RelaySocket { return view.start(transport) })
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = client.Close() })
						server, err := listener.Accept(ctx)
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = server.Close() })
						pairs = append(pairs, [2]Session{client, server})
					}
					// keep both connections alive and alternate traffic so source metadata
					// cannot accidentally be shared across connections on the listener.
					for range 2 {
						for i, pair := range pairs {
							assertRoundTrip(t, pair[0], pair[1], fmt.Sprintf("connection %d", i))
							// full segments and a short tail must arrive as separate
							// authenticated records from the same wildcard address.
							payloads := [][]byte{[]byte("protected"), []byte("different"), []byte("tail")}
							if n, err := pair[1].(DatagramSession).SendDatagrams(ctx, payloads, nil); err != nil || n != len(payloads) {
								t.Fatal(n, err)
							}
							for _, want := range payloads {
								if got, err := receiveDatagram(ctx, pair[0].(DatagramSession)); err != nil || string(got) != string(want) {
									t.Fatal("protected reply lost its source address or boundary", i, err)
								}
							}
						}
					}
				})
			}
		}
	}
}

// hide unconnected UDP methods from quic-go and send through the connected socket.
type connectedQUICPacketConn struct{ net.PacketConn }

func (c connectedQUICPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.PacketConn.(*net.UDPConn).Write(b)
}
