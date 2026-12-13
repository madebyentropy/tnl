package service

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/inspection"
	"github.com/madebyentropy/tnl/internal/publisher/demo"
	"github.com/madebyentropy/tnl/internal/publisher/requestlimit"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestConnectorObservationReceiverFencesBindingIdentityAndCarrier(t *testing.T) {
	b, p, _, _, _ := connectorPeerFixture(t, "unused:1")
	o := tunnelv1.NetworkPathObservation{Version: 1, Number: 1, AccessPath: "connector", ServiceID: p.identity.serviceID,
		ServiceRunID: p.identity.runID, PeerID: p.identity.pairID, BindingGeneration: p.network.generation, ObservedAt: time.Now(), Delivery: "direct"}
	for slot, r := range p.network.relays {
		claimed := &Claimed{ref: b.prepared.connectionRef(b.connections[slot])}
		b.packetSlots[slot], p.deliverySlots[slot] = claimed, claimed
		p.packetPaths[slot] = peer.NewCarrierSlot()
		local, remote := net.Pipe()
		t.Cleanup(func() { _ = remote.Close() })
		if err := p.packetPaths[slot].Install(&peer.StreamCarrier{Conn: local}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.packetPaths[slot].Close() })
		p.pathCarriers[slot].Carrier = p.packetPaths[slot].Generation()
		o.Relays = append(o.Relays, tunnelv1.NetworkPathRelay{Connection: claimed.ref,
			RelayID: r.RelayLease.RelayId, RelayRunID: r.RelayLease.RelayRunId, RelayLeaseRevision: uint64(r.RelayLease.RelayLeaseRevision),
			Hop: tunnelv1.NetworkPathHop{Transport: "wss", RTTMillis: 3, ObservedAt: o.ObservedAt}})
	}
	p.observeConnectorPath(o)
	if p.pathRemote.number != 1 {
		t.Fatal("current binding was not accepted")
	}
	for _, change := range []func(*tunnelv1.NetworkPathObservation){
		func(o *tunnelv1.NetworkPathObservation) { o.Number = 1; o.Delivery = "" },
		func(o *tunnelv1.NetworkPathObservation) { o.BindingGeneration++ },
		func(o *tunnelv1.NetworkPathObservation) { o.OperationID = "changed" },
		func(o *tunnelv1.NetworkPathObservation) { o.BindingChallenge = "changed" },
		func(o *tunnelv1.NetworkPathObservation) { o.ServiceRunID = "srun_" + strings.Repeat("Z", 22) },
		func(o *tunnelv1.NetworkPathObservation) {
			o.AccessPath = "public"
			o.PeerID = "ipp_" + strings.Repeat("Z", 22)
		},
		func(o *tunnelv1.NetworkPathObservation) { o.Relays[0].Connection.ConnectionAssignmentRevision++ },
		func(o *tunnelv1.NetworkPathObservation) { o.Relays[0].RelayLeaseRevision++ },
		func(o *tunnelv1.NetworkPathObservation) { o.ObservedAt = time.Now().Add(-2 * time.Minute) },
	} {
		next, _ := o.Fresh(time.Now())
		next.Number = 2
		change(&next)
		p.observeConnectorPath(next)
		if p.pathRemote.number != 1 || p.pathRemote.value.Delivery != "direct" {
			t.Fatal("replay or unrelated binding replaced current diagnostic", next)
		}
	}
	path := p.connectorNetworkPath("visitor", "trace")
	if path.AccessPath != "connector" || path.ToPublisher.Delivery != "direct" || path.IngressID != "" ||
		path.IngressRegion != "" || path.ToPublisher.ConnectorRelayTransport != "" || path.FromPublisher.Delivery != "" {
		t.Fatal("connector source invented public or unobserved local facts", path)
	}
	if err := p.packetPaths[0].Install(nil); err != nil {
		t.Fatal(err)
	}
	o.Number = 2
	p.observeConnectorPath(o)
	if p.pathRemote.number != 1 {
		t.Fatal("replaced physical carrier accepted predecessor diagnostics")
	}
	checkSuspended := func() {
		t.Helper()
		p.deliveryState = peerDeliverySuspended
		if path := p.connectorNetworkPath("visitor", "trace"); path.ToPublisher.Delivery != "" {
			t.Fatal("suspended binding kept remote selection", path)
		}
		p.deliveryState = peerDeliveryActive
	}
	checkSuspended()
	// the other carrier still has a valid first hop. connector observations
	// cannot supply a region or turn it into an ingress hop.
	slot := uint8(1)
	o.Number, o.Delivery, o.ConnectionSlot = 3, "relay", &slot
	o.Relays = o.Relays[1:]
	o.Relays[0].Region = "unverified"
	p.observeConnectorPath(o)
	to := p.connectorNetworkPath("visitor", "trace").ToPublisher
	if to.Delivery != "relay" || to.ConnectionSlot != slot || to.RelayRegion != "" ||
		to.ConnectorRelayRTTMillis != 3 || to.IngressRelayTransport != "" {
		t.Fatal("connector lost its surviving hop or accepted public relay facts", to)
	}
	checkSuspended()
}

func TestConnectorObservationRequestSummaryKeepsFrozenSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	b, p, verification, opening, _ := connectorPeerFixture(t, "unused:1")
	b.prepared.managedProtocol = config.ProtocolHTTP
	b.prepared.target, b.prepared.managedTargetTLS = "", nil
	var err error
	b.prepared.serviceHTTPRequests, err = requestlimit.NewHTTP(nil)
	if err != nil {
		t.Fatal(err)
	}
	var sample atomic.Int64
	sample.Store(7)
	p.peerRTT = func() muxsession.RTTSample {
		return muxsession.RTTSample{Duration: time.Duration(sample.Load()) * time.Millisecond, ObservedAt: time.Now()}
	}
	paths := make(chan observability.NetworkPath, 2)
	summaries := make(chan inspection.Summary, 2)
	b.prepared.inspectionMode = inspection.SummaryMode
	b.prepared.observeSummary = func(s inspection.Summary) { summaries <- s }
	app := demo.New(demo.Options{Label: "test-publisher"})
	app.SetPublicURL("https://demo.example")
	b.prepared.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := observability.NetworkPathFromContext(r.Context())
		if !ok || r.Header.Get("Tnl-Access-Path") != "connector" || r.Header.Get("Tnl-Ingress-Id") != "" ||
			path.IngressID != "" || path.ToPublisher.Delivery != "" || path.FromPublisher.Delivery != "" {
			t.Error("connector HTTP inferred a public or unobserved delivery path", path, r.Header)
		}
		paths <- path
		// selection and estimator updates during a handler belong to the next
		// request, not this request's inspection record.
		sample.Add(1)
		app.ServeHTTP(w, r)
	})
	client, server := connectorInnerPair(t, ctx, verification)
	served := make(chan error, 1)
	go func() { served <- serveConnectorInner(ctx, p, server) }()
	connectorControl(t, ctx, client, p)
	raw, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	entry := opening("J")
	if _, err = tunnelv1.WriteConnectorPeerVisitorOpening(raw, entry, nil); err != nil {
		t.Fatal(err)
	}
	secured := connectorVisitorTLS(raw, verification, entry.VisitorConnectionID)
	defer secured.Close()
	if err := secured.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(secured)
	for index := range 2 {
		request, _ := http.NewRequest(http.MethodPost, "https://127.0.0.1:15432/ping?challenge=connector", nil)
		request.Close = index == 1
		request.Header.Set("Tnl-Ingress-Id", "forged")
		request.Header.Set("Tnl-Access-Path", "public")
		if err := request.Write(secured); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		var state demo.State
		decodeErr := json.Unmarshal(body, &state)
		if err != nil || decodeErr != nil || response.StatusCode != http.StatusOK || state.Challenge != "connector" ||
			state.NetworkPath == nil || state.NetworkPath.AccessPath != "connector" || state.NetworkPath.PublisherRTTMillis != float64(7+index) {
			t.Fatal(response.StatusCode, string(body), err)
		}
		path, summary := claimedAwait(t, paths), claimedAwait(t, summaries)
		if path.AccessPath != "connector" || path.PublisherRTTMillis != float64(7+index) ||
			path.VisitorConnectionID != entry.VisitorConnectionID || summary.NetworkPath == nil || *summary.NetworkPath != path {
			t.Fatal("inspection replaced the request snapshot with connection-start or later state", path, summary.NetworkPath)
		}
	}
	_ = secured.Close()
	p.Close()
	if err := claimedAwait(t, served); err != nil {
		t.Fatal(err)
	}
}
