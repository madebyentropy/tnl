package daemon

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationRelayQUIC(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	for _, standalone := range []bool{false, true} {
		t.Run(fmt.Sprintf("standalone=%t", standalone), func(t *testing.T) {
			f := newServiceRuntimeFixtureTiming(t, standalone, nil, false)
			checkRelayTransportTraffic(t, f, tunnel.TransportQUIC)
		})
	}
}

func checkRelayTransportTraffic(t *testing.T, f *privateSeparatedFixture, transport tunnel.Transport) {
	t.Helper()
	target := startPrivateEchoTarget(t, f.owner)
	key, err := opaqueid.New(opaqueid.IdempotencyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	service, err := f.identity.routes.CreateService(t.Context(), f.identity.teamID, "quic-transport", key, controlv1.ServiceMetadata{Protocol: controlv1.Tcp}, nil)
	if err != nil {
		t.Fatal(err)
	}
	claimed := make(chan *publisherservice.Claimed, 8)
	f.publisherConnections = claimed
	f.publisherTCPOnly = transport == tunnel.TransportWSS
	startPrivateHTTPPublisher(t, f, service, target.address)
	for range 2 {
		select {
		case connection := <-claimed:
			if connection.Transport() != transport {
				t.Fatal("publisher changed the selected transport", connection.Transport())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("publisher did not claim both verified relay connections")
		}
	}
	person, err := f.identity.authority.IdentityContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	control, err := connectorstream.NewControl(f.identity.routes, f.identity.state, person.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	quic, wss := f.connectors()
	if transport == tunnel.TransportQUIC {
		wss = privateDisabledConnector()
	} else {
		quic = privateDisabledConnector()
	}
	listener, stop := startRuntimeConnector(t, f, service, connectorstream.Config{
		Control: control, IdentityID: person.Identity.Id, RelayQUIC: quic, RelayWebSocket: wss,
	})
	defer stop()
	connection, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	const message = "relay carries application bytes\n"
	if _, err := io.WriteString(connection, message); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(connection, response); err != nil || string(response) != message {
		t.Fatalf("application response = %q, %v", response, err)
	}
}
