//go:build darwin || linux

package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
)

var connectorUDPStreamBytes = flag.Int64("tnl-connector-udp-stream-bytes", 8<<20, "application bytes per direction and retained connection in the connector UDP streaming workload")

// fixed-size streams separate bandwidth from request/response latency. all
// paths use the same target, bytes, digest checks, half-close and final reply.
func TestLoadConnectorUDPStreaming(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	checkConnectorStreamBytes(t)
	for _, path := range []string{"direct-tcp", "quic-streams", "direct-quic", string(pathselection.Auto), string(pathselection.PreferDirect), "direct-batch", "relay-only", "relay-small-batch", "relay-mtu"} {
		t.Run(path, func(t *testing.T) {
			var address string
			var legs [2]referencePacketCounts
			dial := func() (net.Conn, error) { return net.DialTimeout("tcp", address, time.Second) }
			measure := func(_ *testing.T, _ byte, _ int, work func()) { work() }
			switch path {
			case "quic-streams":
				client, server := connectorQUICSessions(t)
				ctx, stop := context.WithCancel(t.Context())
				serveConnectorStreamTarget(t, newRuntimeTopology(t), func() (net.Conn, error) {
					return server.AcceptStream(ctx)
				}, stop, false)
				dial = func() (net.Conn, error) {
					open, cancel := context.WithTimeout(ctx, time.Second)
					defer cancel()
					return client.OpenStream(open)
				}
			case "direct-tcp", "direct-quic":
				address = startConnectorUDPStreamTargetAt(t, newRuntimeTopology(t), "127.0.0.1:0", false)
				if path == "direct-quic" {
					address = connectorQUICControl(t, address)
				}
			default:
				f := newConnectorDirectFixture(t)
				target := startConnectorUDPStreamTargetAt(t, f.owner, "127.0.0.1:0", false)
				observations := connectorDirectObservations(t)
				small := path == "relay-only" || path == "relay-small-batch"
				batch := path == "relay-mtu" || path == "relay-small-batch" || path == "direct-batch"
				sockets, packets := connectorSockets(t, f, nil, batch, small)
				options, mode := connectorDirectOptions(observations), pathselection.Mode(path)
				if path == "direct-batch" {
					mode = pathselection.PreferDirect
				}
				relayOnly := small || path == "relay-mtu"
				if relayOnly {
					mode = pathselection.Auto
					options[0].DisableDirect, options[1].DisableDirect = true, true
				}
				if relayOnly || path == "direct-batch" {
					for i := range options {
						options[i].ObservePacket = legs[i].observe
					}
				}
				prepared := startConnectorDirectRuntime(t, f, target, sockets, options, mode)
				defer prepared.stop()
				address = prepared.listener.Addr().String()
				warm, err := dial()
				if err != nil {
					t.Fatal(err)
				}
				_, err = connectorUDPStreamExchange(warm, 'b', 64)
				if err = errors.Join(err, warm.Close()); err != nil {
					t.Fatal("stream warmup", err)
				}
				if !relayOnly {
					waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
				}
				before := readRebindingObservation(t, f, prepared.service.Id)
				defer assertConnectorDirectOwner(t, f, prepared, before, false)
				measure = func(t *testing.T, direction byte, workers int, work func()) {
					size := uint64(*connectorUDPStreamBytes) * uint64(workers)
					want := [2]uint64{size, size}
					if direction == 'u' {
						want[1] = 1
					} else if direction == 'd' {
						want[0] = 1
					}
					switch {
					case relayOnly:
						connectorRelayOnly(t, prepared.relay, packets, &legs, want, batch, work)
						return
					case path == "direct-batch":
						connectorDirectBatch(t, packets, &legs, want, work)
					default:
						connectorDirectOnly(t, packets, work)
					}
					// the direct-only fault also drops management QUIC. prove both
					// legs renewed on the same binding after the outage, outside the
					// measurement, before another fault or owner shutdown.
					restored := time.Now()
					privateWait(t, 10*time.Second, func(ctx context.Context) (bool, error) {
						var claims int
						err := f.inspect.QueryRowContext(ctx, `SELECT count(*) FROM control.connector_peer_pair_leg_claims
							WHERE pair_id=$1 AND delivery_generation=$2 AND requested_at>$3 AND confirmed_until>now()`,
							before.pairID, before.generation, restored).Scan(&claims)
						return claims == 2, err
					})
				}
			}
			for _, direction := range []byte{'u', 'd', 'b'} {
				for _, workers := range []int{1, connectorUDPWorkers} {
					t.Run(fmt.Sprintf("direction=%c/workers=%d", direction, workers), func(t *testing.T) {
						measure(t, direction, workers, func() { measureConnectorUDPStream(t, dial, direction, workers, *connectorUDPStreamBytes) })
					})
				}
			}
		})
	}
}

func checkConnectorStreamBytes(t *testing.T) {
	t.Helper()
	if *connectorUDPStreamBytes < 64<<10 || *connectorUDPStreamBytes > 1<<30 {
		t.Fatal("connector UDP streaming requires 64 KiB–1 GiB per direction and connection")
	}
}

func connectorDirectBatch(t *testing.T, packets [2]*connectorDirectPacketConn, legs *[2]referencePacketCounts, want [2]uint64, work func()) {
	t.Helper()
	before := [2]map[string]referenceCarrierCounts{legs[0].snapshot(), legs[1].snapshot()}
	batches := [2]uint64{packets[0].directBatched.Load(), packets[1].directBatched.Load()}
	connectorDirectOnly(t, packets, work)
	for i, socket := range packets {
		start, end := before[i]["direct"], legs[i].snapshot()["direct"]
		submitted, received := end.Submitted-start.Submitted, end.Received-start.Received
		batched := socket.directBatched.Load() - batches[i]
		t.Logf("direct UDP side=%d attempted=%d submitted=%d received=%d send_dropped=%d receive_dropped=%d batched_packets=%d",
			i, end.Attempted-start.Attempted, submitted, received, end.SendDropped-start.SendDropped,
			end.ReceiveDropped-start.ReceiveDropped, batched)
		if submitted < want[i] || received < want[1-i] || end.Submitted+end.SendDropped > end.Attempted || want[i] > 1 && batched == 0 {
			t.Errorf("side %d lacks direct batch delivery: need at least %d sent and %d received", i, want[i], want[1-i])
		}
	}
}

func connectorRelayOnly(t *testing.T, relay *udpRelayTraffic, packets [2]*connectorDirectPacketConn, legs *[2]referencePacketCounts, want [2]uint64, batch bool, work func()) {
	t.Helper()
	sent, read, whole := relay.payload.sent.Load(), relay.payload.received.Load(), relay.whole.Load()
	txRecords, rxRecords := relay.sent.Load(), relay.received.Load()
	var sentPath, readPath [2]uint64
	for i := range relay.byPath {
		sentPath[i], readPath[i] = relay.byPath[i].sent.Load(), relay.byPath[i].received.Load()
	}
	before := [2]map[string]referenceCarrierCounts{legs[0].snapshot(), legs[1].snapshot()}
	var sentBefore, readBefore, batchedBefore [2]uint64
	for i, p := range packets {
		sentBefore[i], readBefore[i] = p.protectedSent.Load(), p.protectedRead.Load()
		batchedBefore[i] = p.protectedBatch.Load()
	}
	work()
	tx, rx := relay.payload.sent.Load()-sent, relay.payload.received.Load()-read
	whole = relay.whole.Load() - whole
	t.Logf("relay payload sent=%d received=%d sessions=%d whole=%d", tx, rx, relay.sessions.Load(), whole)
	t.Logf("relay records sent=%d received=%d", relay.sent.Load()-txRecords, relay.received.Load()-rxRecords)
	if packets[0].smallRelayPath && whole != 0 {
		t.Error("whole data bypassed the small relay path")
	}
	// a short stream can finish during discovery. a full duplex comparison
	// must exercise the selected packet size on the real sockets.
	if !packets[0].smallRelayPath && min(want[0], want[1]) >= 512<<20 && whole == 0 {
		t.Error("full-size relay comparison delivered only fragments")
	}
	after := [2]map[string]referenceCarrierCounts{legs[0].snapshot(), legs[1].snapshot()}
	var covered [2]uint64
	for i, slot := range []string{"slot0", "slot1"} {
		up, down := relay.byPath[i].sent.Load()-sentPath[i], relay.byPath[i].received.Load()-readPath[i]
		upload := min(up, after[0][slot].Submitted-before[0][slot].Submitted, after[1][slot].Received-before[1][slot].Received)
		download := min(down, after[1][slot].Submitted-before[1][slot].Submitted, after[0][slot].Received-before[0][slot].Received)
		t.Logf("relay path=%d upload=%d download=%d covered_upload=%d covered_download=%d", i, up, down, upload, download)
		covered[0] += upload
		covered[1] += download
	}
	if tx < want[0] || rx < want[1] || covered[0] < want[0] || covered[1] < want[1] || relay.invalid.Load() != 0 || relay.sessions.Load() != 2 {
		t.Error("expected two retained relay connections and valid data in both directions")
	}
	for i, p := range packets {
		start, end := before[i]["udp"], after[i]["udp"]
		submitted, received := end.Submitted-start.Submitted, end.Received-start.Received
		t.Logf("relay UDP side=%d attempted=%d submitted=%d received=%d send_dropped=%d receive_dropped=%d probes_sent=%d probes_received=%d",
			i, end.Attempted-start.Attempted, submitted, received, end.SendDropped-start.SendDropped,
			end.ReceiveDropped-start.ReceiveDropped, end.ProbeSent-start.ProbeSent, end.ProbeReceived-start.ProbeReceived)
		// the connector sends uploads; the publisher sends downloads.
		// even a one-way transfer needs the verified request and final reply.
		if submitted < want[i] || received < want[1-i] || end.Submitted+end.SendDropped > end.Attempted {
			t.Errorf("side %d lacks protected UDP delivery: need at least %d sent and %d received", i, want[i], want[1-i])
		}
		// the socket sees ciphertext, including framing and probes. require
		// wire coverage independently of authenticated data above on both legs.
		wireSent, wireRead := p.protectedSent.Load()-sentBefore[i], p.protectedRead.Load()-readBefore[i]
		batched := p.protectedBatch.Load() - batchedBefore[i]
		t.Logf("protected UDP socket side=%d sent=%d received=%d batched_bytes=%d total_oversize_drops=%d", i, wireSent, wireRead, batched, p.oversizeDrops.Load())
		if wireSent < want[i] || wireRead < want[1-i] {
			t.Errorf("side %d lacks physical UDP coverage", i)
		}
		if batch && want[i] > 1 && batched == 0 {
			t.Errorf("side %d never submitted a protected UDP batch", i)
		}
		if p.smallRelayPath && want[i] >= 512<<20 && p.oversizeDrops.Load() == 0 {
			t.Errorf("side %d never exercised the 1,200-byte relay limit", i)
		}
		if p.directDataSent.Load() != 0 || p.directDataRead.Load() != 0 || p.latestAttempt.Load() != 0 {
			t.Errorf("side %d used direct UDP with direct delivery disabled", i)
		}
	}
}

// both controls use the connector's stream windows, 1200-byte packets,
// verified TLS and one shared QUIC connection.
func connectorQUICSessions(t *testing.T) (muxsession.Session, muxsession.Session) {
	t.Helper()
	const name = "stream.test"
	ca := newTestCertificateAuthority(t)
	config := muxsession.QUICConfig{Config: tunnel.ConnectorQUICConfig()}
	listener, err := muxsession.ListenQUIC("127.0.0.1:0", serviceRuntimeTLS(t, ca, name), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dialer := muxsession.OwnedQUICConnector{TLSConfig: &tls.Config{RootCAs: ca.roots, MinVersion: tls.VersionTLS13}, Config: config}
	client, err := dialer.Connect(ctx, muxsession.Endpoint{Address: listener.Addr().String(), ServerName: name})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return client, server
}

// keep the two local TCP legs for comparison with tnl.
func connectorQUICControl(t *testing.T, target string) string {
	t.Helper()
	client, server := connectorQUICSessions(t)
	return connectorQUICBridge(t, target, client, server, false)
}

func connectorQUICBridge(t *testing.T, target string, client, server muxsession.Session, visitorTLS bool) string {
	t.Helper()
	openStream := func(ctx context.Context) (net.Conn, error) { return client.OpenStream(ctx) }
	acceptStream := func(ctx context.Context) (net.Conn, error) { return server.AcceptStream(ctx) }
	if visitorTLS {
		openStream, acceptStream = pipelineVisitorTLS(t, client, server)
	}
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	bridge := func(accept func() (net.Conn, error), open func(context.Context) (net.Conn, error)) {
		for {
			conn, err := accept()
			if err != nil {
				if life.Err() == nil {
					t.Error("QUIC control accept", err)
				}
				return
			}
			workers.Go(func() {
				defer conn.Close()
				ctx, cancel := context.WithTimeout(life, 5*time.Second)
				defer cancel()
				out, err := open(ctx)
				if err != nil {
					t.Error("QUIC control open", err)
					return
				}
				defer out.Close()
				until := time.Now().Add(2 * time.Minute)
				_ = conn.SetDeadline(until)
				_ = out.SetDeadline(until)
				if _, err := streamcopy.Copy(conn, out); err != nil {
					t.Error("QUIC control copy", err)
				}
			})
		}
	}
	workers.Go(func() {
		bridge(local.Accept, openStream)
	})
	workers.Go(func() {
		bridge(func() (net.Conn, error) { return acceptStream(life) }, func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		})
	})
	t.Cleanup(func() {
		stop()
		_ = local.Close()
		workers.Wait()
	})
	return local.Addr().String()
}

func measureConnectorUDPStream(t *testing.T, dial func() (net.Conn, error), direction byte, workers int, count int64) {
	t.Helper()
	connections := make([]net.Conn, workers)
	for index := range connections {
		connection, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		connections[index] = connection
		defer connection.Close()
	}
	var window connectorUDPWindow
	window.start(t)
	type result struct {
		bytes int64
		err   error
	}
	results := make(chan result, workers)
	for _, connection := range connections {
		go func() {
			n, err := connectorUDPStreamExchange(connection, direction, count)
			results <- result{n, err}
		}()
	}
	var verified int64
	for range connections {
		r := <-results
		if r.err != nil {
			t.Error("stream exchange", r.err)
		}
		verified += r.bytes
	}
	elapsed, cpu, allocated, allocations := window.finish(t)
	total := count * int64(workers)
	if direction == 'b' {
		total *= 2
	}
	if verified != total {
		t.Fatalf("verified %d of %d application bytes", verified, total)
	}
	t.Logf("connector_udp_stream direction=%c workers=%d bytes=%d elapsed=%s mbits_per_second=%.3f cpu=%s allocated_bytes=%d allocations=%d",
		direction, workers, total, elapsed, float64(total)*8/elapsed.Seconds()/1e6, cpu, allocated, allocations)
}
