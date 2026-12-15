package daemon

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/benchworkload"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
)

const referenceUDPStreamBytes = 8 << 20

type udpReferencePhase struct {
	name             string
	plain            bool
	workers, payload int
	direction        byte
	duration         time.Duration
}

func referenceUDPPhases(reverse bool) []udpReferencePhase {
	var phases []udpReferencePhase
	paths := []string{"tcp", "udp"}
	for _, path := range paths {
		phases = append(phases, udpReferencePhase{name: "warmup-" + path, plain: path == "tcp", workers: 16, payload: 256, duration: 10 * time.Second})
	}
	if reverse {
		slices.Reverse(paths)
	}
	for _, size := range []int{256, 64 << 10} {
		for _, workers := range []int{1, 16} {
			for _, path := range paths {
				phases = append(phases, udpReferencePhase{
					name: fmt.Sprintf("echo-%d-%d-%s", size, workers, path), plain: path == "tcp",
					workers: workers, payload: size, duration: 30 * time.Second,
				})
			}
		}
	}
	for _, direction := range []byte{'u', 'd', 'b'} {
		for _, workers := range []int{1, 16} {
			for _, path := range paths {
				phases = append(phases, udpReferencePhase{
					name: fmt.Sprintf("stream-%c-%d-%s", direction, workers, path), plain: path == "tcp",
					workers: workers, direction: direction,
				})
			}
		}
	}
	return phases
}

func runReferenceUDP(t *testing.T, database *sql.DB, service connectLoadService) {
	owner := func() (pair, run string, generation int64) {
		t.Helper()
		if referenceIngress() {
			if err := database.QueryRowContext(integrationOperationContext(t), `SELECT min(id) FROM control.service_runs
				WHERE service_id=$1 AND closed_at IS NULL AND NOT EXISTS (SELECT 1 FROM control.connector_peer_pairs WHERE service_id=$1)
				HAVING count(*)=1`, service.Service.Id).Scan(&run); err != nil {
				t.Fatal("expected one public run and no connector", err)
			}
			return
		}
		err := database.QueryRowContext(integrationOperationContext(t), `SELECT min(id),min(service_run_id),min(delivery_generation)
			FROM control.connector_peer_pairs WHERE service_id=$1 HAVING count(*)=1`, service.Service.Id).Scan(&pair, &run, &generation)
		if err != nil {
			t.Fatal("expected one connector pair", err)
		}
		return
	}
	pair, run, generation := owner()
	assignments := separatedConnectionAssignments(t, database)
	for _, phase := range referenceUDPPhases(*referenceReverse) {
		name := phase.name
		separatedWait(t, name+".prepared", 45*time.Second, nil)
		if referenceIngress() && !phase.plain {
			waitReferenceIngress(t)
		} else if referenceLocalPaths() && !phase.plain {
			separatedWait(t, name+".observing", 10*time.Second, nil)
		}
		before := separatedCapture(t, database, name+"-before")
		stop := func() {}
		if phase.duration != 0 {
			stop = sampleSeparatedResources(t, name)
		}
		separatedWrite(t, name+".start", time.Now().Add(time.Second))
		separatedWait(t, name+".done", 2*time.Minute+15*time.Second, nil)
		stop()
		if !referenceIngress() && referenceLocalPaths() && !phase.plain {
			separatedWait(t, name+".observed", 10*time.Second, nil)
		}
		after := separatedCapture(t, database, name+"-after")
		assertSeparatedNoMemoryLimitEvents(t, name, before, after)
		assertSeparatedNoRejections(t, name, before, after)
		separatedWrite(t, name+".captured", true)
	}
	if !referenceLocalPaths() {
		separatedWait(t, "udp.recovered", 90*time.Second, nil)
	}
	if p, r, g := owner(); p != pair || r != run || g != generation {
		t.Error("UDP workload replaced the connector pair, service run or relay binding")
	}
	if separatedConnectionAssignments(t, database) != assignments {
		t.Error("UDP workload replaced a publisher connection")
	}
	separatedWrite(t, "udp.stop", true)
}

type referenceDial func(context.Context, string, string) (net.Conn, error)

func referenceIngressVisitor(t *testing.T, ctx context.Context, owner *runtimeTopology, service connectLoadService) (string, referenceDial) {
	state, client := connectLoadClient(t, ctx, owner)
	profile, err := state.Server(ctx, client.ServerEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	person, err := client.Authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	control, err := connectorstream.NewControl(client.Control, profile, person.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := control.ConnectorSigner(ctx, person.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	certificate := issueVisitorCertificate(t, client.Control, service.Service.Id, signer.Subject.DeviceID)
	endpoint := service.Service.Endpoint
	dialer := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: separatedRoots(t, "route-roots.pem"),
		ServerName: endpoint.Hostname, Certificates: []tls.Certificate{certificate}}}
	return net.JoinHostPort("ingress", strconv.Itoa(int(endpoint.Port))), dialer.DialContext
}

func runReferenceUDPVisitor(t *testing.T, ctx context.Context, component string, owner *runtimeTopology) {
	var services []connectLoadService
	var listener string
	var startup benchworkload.Histogram
	if !separatedRead(t, ctx, "connect.services", &services) {
		return
	}
	var dial referenceDial = (&net.Dialer{}).DialContext
	if referenceIngress() {
		started := time.Now()
		listener, dial = referenceIngressVisitor(t, ctx, owner, services[0])
		startup.Observe(time.Since(started))
	} else if !separatedRead(t, ctx, "udp.listener", &listener) || !separatedRead(t, ctx, "udp.startup", &startup) {
		return
	}
	separatedWrite(t, component+".connect-ready", startup)
	for _, phase := range referenceUDPPhases(*referenceReverse) {
		address := listener
		open := dial
		if phase.plain {
			address = services[0].Target
			open = (&net.Dialer{}).DialContext
		}
		if phase.direction == 0 {
			runReferenceUDPEcho(t, ctx, phase, address, open)
		} else {
			runReferenceUDPStream(t, ctx, phase, address, open)
		}
		separatedWrite(t, phase.name+".done", true)
		if !separatedRead(t, ctx, phase.name+".captured", nil) {
			return
		}
	}
	if !referenceLocalPaths() {
		probeReferenceUDPRecovery(t, listener, dial)
		separatedWrite(t, "udp.recovered", true)
	}
	separatedWrite(t, component+".connect-stopped", !t.Failed())
	<-ctx.Done()
}

func referenceUDPStart(t *testing.T, name string) time.Time {
	separatedWrite(t, name+".prepared", true)
	var start time.Time
	separatedWait(t, name+".start", 30*time.Second, &start)
	return start
}

func runReferenceUDPEcho(t *testing.T, ctx context.Context, phase udpReferencePhase, address string, dial referenceDial) {
	if referenceIngress() && !phase.plain {
		// completing visitor TLS does not mean ingress has received the
		// publisher's capacity acknowledgment. prove target admission with
		// a small framed echo before sending the full preparation payload.
		open := dial
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := open(ctx, network, address)
			if err != nil {
				return nil, err
			}
			deadline, _ := ctx.Deadline()
			frame := [12]byte{3: 8}
			var got [12]byte
			if err = conn.SetDeadline(deadline); err == nil {
				_, err = conn.Write(frame[:])
			}
			if err == nil {
				_, err = io.ReadFull(conn, got[:])
			}
			if err == nil && got != frame {
				err = fmt.Errorf("ingress target admission echo mismatch")
			}
			if err != nil {
				return nil, errors.Join(err, conn.Close())
			}
			return conn, nil
		}
	}
	visitor := &benchworkload.TCPVisitor{PayloadBytes: phase.payload, DialContext: dial}
	addresses := []string{address}
	if _, err := visitor.Prepare(ctx, addresses, phase.workers); err != nil {
		t.Fatal("prepare", phase.name, err)
	}
	defer func() {
		if err := visitor.Close(); err != nil {
			t.Error(err)
		}
	}()
	var result separatedVisitorResult
	expected := *runtimeLoadRPS * int(phase.duration/time.Second)
	result.Requests = make([]benchworkload.RequestResult, 0, expected)
	summary, err := visitor.Run(ctx, benchworkload.VisitorConfig{
		Rate: *runtimeLoadRPS, Workers: phase.workers, QueueSlots: *runtimeLoadQueue,
		Start: referenceUDPStart(t, phase.name), Duration: phase.duration,
		OnResult: func(row benchworkload.RequestResult) {
			row.URL = "tcp://" + row.URL
			row.PublisherTransport = "quic"
			if phase.plain {
				row.PublisherTransport = "direct"
			} else if referencePublisherWSS() {
				row.PublisherTransport = "wss"
			}
			result.Requests = append(result.Requests, row)
		},
	}, addresses)
	result.VisitorResult = summary
	separatedResult(t, phase.name+"-visitors", []separatedVisitorResult{result})
	if err != nil || summary.Scheduled != expected || summary.Bytes != int64(summary.Successes*(phase.payload+4)) {
		t.Fatal("incomplete echo measurement", phase.name, err, summary.Scheduled, summary.Bytes)
	}
	if phase.duration == 10*time.Second && summary.Err() != nil {
		t.Fatal("echo warmup", phase.name, summary.Err())
	}
	t.Logf("%s verified=%d missed=%d failures=%d expired=%d", phase.name, summary.Successes, summary.Missed, summary.Failures, summary.QueueExpired)
}

func runReferenceUDPStream(t *testing.T, ctx context.Context, phase udpReferencePhase, address string, dial referenceDial) {
	connections := make([]net.Conn, phase.workers)
	for i := range connections {
		open, cancel := context.WithTimeout(ctx, time.Second)
		conn, err := dial(open, "tcp", address)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		connections[i] = conn
		referenceUDPExchange(t, conn, 'w', i)
	}
	if err := benchworkload.WaitUntil(ctx, referenceUDPStart(t, phase.name)); err != nil {
		t.Fatal(err)
	}
	type transfer struct {
		bytes int64
		err   error
	}
	results := make(chan transfer, phase.workers)
	started := time.Now()
	for _, conn := range connections {
		go func() {
			n, err := connectorUDPStreamExchange(conn, phase.direction, referenceUDPStreamBytes)
			results <- transfer{n, err}
		}()
	}
	var verified int64
	for range connections {
		result := <-results
		if result.err != nil {
			t.Error(phase.name, result.err)
		}
		verified += result.bytes
	}
	elapsed := time.Since(started)
	separatedResult(t, phase.name, map[string]any{"bytes": verified, "elapsed": elapsed, "workers": phase.workers, "direction": string(phase.direction)})
	expected := int64(referenceUDPStreamBytes * phase.workers)
	if phase.direction == 'b' {
		expected *= 2
	}
	if verified != expected {
		t.Fatalf("%s verified %d bytes, expected %d", phase.name, verified, expected)
	}
	t.Logf("%s verified=%d elapsed=%s", phase.name, verified, elapsed)
}

func referenceUDPExchange(t *testing.T, conn net.Conn, kind byte, index int) {
	t.Helper()
	var message [9]byte
	message[0] = kind
	binary.BigEndian.PutUint64(message[1:], uint64(index))
	connectorDirectExchange(t, conn, string(message[:]))
}

func probeReferenceUDPRecovery(t *testing.T, listener string, dial referenceDial) {
	if !referenceIngress() {
		separatedWrite(t, "udp.prepare-loss", true)
		separatedWait(t, "udp.armed", 30*time.Second, nil)
	}
	connections := make([]net.Conn, 16)
	for i := range connections {
		open, cancel := context.WithTimeout(t.Context(), time.Second)
		conn, err := dial(open, "tcp", listener)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		connections[i] = conn
		referenceUDPExchange(t, conn, 'r', i)
	}
	if referenceIngress() {
		waitReferenceIngress(t)
	}
	separatedWrite(t, "udp.lose-direct", true)
	var lost, restored time.Time
	separatedWait(t, "udp.lost", 5*time.Second, &lost)
	referenceUDPExchange(t, connections[0], 's', 0)
	fallback := time.Since(lost)
	for i, conn := range connections[1:] {
		referenceUDPExchange(t, conn, 's', i+1)
	}
	separatedWrite(t, "udp.restore", true)
	separatedWait(t, "udp.restored", 55*time.Second, &restored)
	referenceUDPExchange(t, connections[0], 't', 0)
	recovery := time.Since(restored)
	for i, conn := range connections[1:] {
		referenceUDPExchange(t, conn, 't', i+1)
	}
	separatedResult(t, "udp-recovery", map[string]any{"retained": len(connections), "fallback": fallback, "recovery": recovery})
}
