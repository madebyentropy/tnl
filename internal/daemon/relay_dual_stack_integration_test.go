package daemon

import (
	"fmt"
	"net"
	"testing"

	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
)

func TestIntegrationRelayDualStack(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	for _, ip := range []string{"127.0.0.1", "::1"} {
		for _, transport := range []tunnel.Transport{tunnel.TransportQUIC, tunnel.TransportWSS} {
			t.Run(ip+"/"+string(transport), func(t *testing.T) {
				plan := func(owner *runtimeTopology, config daemonconfig.Config, ca *testCertificateAuthority) []relayProcessSettings {
					var relays []relayProcessSettings
					for i := range 2 {
						tcp, packet := dualStackRelaySockets(t, owner)
						relays = append(relays, planFixtureRelaySockets(t, owner, config, ca,
							fmt.Sprintf("private-relay-%d", i), tcp, packet))
					}
					return relays
				}
				f := newServiceRuntimeFixturePlan(t, false, nil, false, nil, plan)
				// change only the socket destination. certificates, publisher assignment,
				// connector exact-process selection, and authentication remain real.
				for _, addresses := range []map[string]string{f.tcpAddresses, f.quicAddresses} {
					for endpoint, address := range addresses {
						_, port, err := net.SplitHostPort(address)
						if err != nil {
							t.Fatal(err)
						}
						addresses[endpoint] = net.JoinHostPort(ip, port)
					}
				}
				checkRelayTransportTraffic(t, f, transport)
			})
		}
	}
}

func dualStackRelaySockets(t *testing.T, owner *runtimeTopology) (net.Listener, net.PacketConn) {
	t.Helper()
	tcp, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	owner.cleanupResource(t, func() { _ = tcp.Close() })
	packet, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	owner.cleanupResource(t, func() { _ = packet.Close() })
	return tcp, packet
}
