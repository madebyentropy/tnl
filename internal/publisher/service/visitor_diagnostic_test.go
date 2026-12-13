package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/failure/diagnostic"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/publisher/proxy"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestClientVisitorDiagnosticsDistinguishDisconnectsFromFailures(t *testing.T) {
	for _, test := range []struct {
		name       string
		err, cause error
		want       bool
	}{
		{"visitor EOF", io.EOF, nil, false},
		{"canceled EOF", errors.Join(context.Canceled, io.EOF), nil, false},
		{"independent failure", errors.Join(context.Canceled, errors.New("private failure")), nil, true},
		{"target cause", io.EOF, errors.New("private target failure"), true},
		{"classified target EOF", diagnostic.Wrap(diagnostic.TargetUnavailable, io.EOF), nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var summaries []string
			ctx := operatorlog.WithClientOutput(t.Context(), false, func(text string) { summaries = append(summaries, text) })
			d := publicVisitorDiagnostic{
				header:  tunnelv1.ServiceForwardingHeader{ServiceStreamHeader: tunnelv1.ServiceStreamHeader{PublicService: &tunnelv1.PublicServiceAdmission{}}},
				started: time.Now(), step: "visitor_tls", cause: test.cause,
				summaryBudget: operatorlog.NewBudget(0, 1),
			}
			d.finish(ctx, test.err)
			if (len(summaries) == 1) != test.want || strings.Contains(strings.Join(summaries, ""), "private") {
				t.Fatal("wrong client diagnostic", summaries)
			}
		})
	}
}

func TestClientHTTPDiagnosticsRecoverAfterTargetRestartUnderTraffic(t *testing.T) {
	const requests = 4
	entered := make(chan struct{}, requests)
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-r.Context().Done()
	}))
	defer target.Close()
	address := target.Listener.Addr().String()
	forward, err := proxy.New(proxy.Config{Target: target.URL, Hostname: "app.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer forward.Close()
	summaries := make(chan string, requests)
	completed := make(chan observability.PublisherHTTPCompletion, 2*requests)
	ctx := operatorlog.WithClientOutput(t.Context(), false, func(text string) { summaries <- text })
	d := publicVisitorDiagnostic{summaryBudget: operatorlog.NewBudget(0, 1)}
	ctx = observability.WithPublisherHTTPCompletion(ctx, func(ctx context.Context, result observability.PublisherHTTPCompletion) {
		d.observeHTTP(ctx, result)
		completed <- result
	})
	publisher := httptest.NewUnstartedServer(observability.PublisherHTTP(http.HandlerFunc(forward.ServeAdmittedHTTP)))
	publisher.Config.BaseContext = func(net.Listener) context.Context { return ctx }
	publisher.Start()
	defer publisher.Close()
	client := publisher.Client()
	client.Timeout = 5 * time.Second
	responses := make(chan *http.Response, requests)
	for range requests {
		go func() {
			response, err := client.Get(publisher.URL)
			if err != nil {
				t.Error(err)
			}
			responses <- response
		}()
	}
	for range requests {
		claimedAwait(t, entered)
	}
	target.CloseClientConnections()
	target.Close()
	for range requests {
		response := claimedAwait(t, responses)
		if response == nil {
			t.Fatal("in-flight request lost its failure response")
		}
		pendingHTTPResponse(t, response, http.StatusBadGateway)
		result := claimedAwait(t, completed)
		if !errors.Is(result.Err, io.EOF) || result.ResponseOrigin != "tnl" {
			t.Fatal("target EOF lost its cause or response origin", result)
		}
	}
	if len(summaries) != 1 || !strings.Contains(<-summaries, "local app failed (HTTP 502)") {
		t.Fatal("target restart hid failures or flooded the terminal")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	replacement := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	_ = replacement.Listener.Close()
	replacement.Listener = listener
	replacement.Start()
	defer replacement.Close()
	for range requests {
		response, err := client.Get(publisher.URL)
		if err != nil {
			t.Fatal("publisher did not recover after target restart", err)
		}
		pendingHTTPResponse(t, response, http.StatusNoContent)
		result := claimedAwait(t, completed)
		if result.Err != nil || result.ResponseOrigin != "local_service" {
			t.Fatal("replacement target did not serve the request", result)
		}
	}
	if len(summaries) != 0 {
		t.Fatal("recovery emitted a failure summary")
	}
}

func TestClientDebugRetainsRoutineDisconnectDetails(t *testing.T) {
	var output bytes.Buffer
	previous, previousBudget := log.Writer(), publicVisitorLogBudget
	log.SetOutput(&output)
	publicVisitorLogBudget = operatorlog.NewBudget(0, 1)
	t.Cleanup(func() {
		log.SetOutput(previous)
		publicVisitorLogBudget = previousBudget
	})
	ctx := operatorlog.WithClientOutput(t.Context(), true, func(string) {
		t.Error("debug used the summary renderer")
	})
	d := publicVisitorDiagnostic{started: time.Now(), step: "visitor_tls",
		header: tunnelv1.ServiceForwardingHeader{ServiceStreamHeader: tunnelv1.ServiceStreamHeader{
			VisitorConnectionID: "vc_debug", PublicService: &tunnelv1.PublicServiceAdmission{},
		}},
	}
	d.finish(ctx, io.EOF)
	if text := output.String(); !strings.Contains(text, "visitor_connection_id=vc_debug") ||
		!strings.Contains(text, "step=visitor_tls result=eof") {
		t.Fatal("debug lost disconnect details", text)
	}
}

func TestClientHTTPDiagnosticsKeepTargetEOFAndBoundRepeatedFailures(t *testing.T) {
	var summaries []string
	ctx := operatorlog.WithClientOutput(t.Context(), false, func(text string) { summaries = append(summaries, text) })
	d := publicVisitorDiagnostic{summaryBudget: operatorlog.NewBudget(0, 1)}
	d.observeHTTP(ctx, observability.PublisherHTTPCompletion{Err: io.EOF, Status: 200, ResponseOrigin: "local_service"})
	if len(summaries) != 0 {
		t.Fatal("visitor disconnect was printed", summaries)
	}
	for range 100 {
		d.observeHTTP(ctx, observability.PublisherHTTPCompletion{Err: io.EOF, Status: 502, ResponseOrigin: "tnl"})
	}
	if len(summaries) != 1 || !strings.Contains(summaries[0], "local app failed (HTTP 502)") {
		t.Fatal("target EOF was hidden or flooded the terminal", summaries)
	}
}

func TestClientAdmissionDiagnosticSeparatesDrainAndCapacity(t *testing.T) {
	for _, draining := range []bool{false, true} {
		t.Run(fmt.Sprint(draining), func(t *testing.T) {
			bound := newHTTPAdmissionTestRun(t, 1)
			bound.resources.HTTPPending = 1
			if draining {
				if err := bound.startDrain(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
			} else {
				a, client := openHTTPAdmissionTest(t, bound, 0, nil)
				t.Cleanup(func() { _ = client.Close(); _ = a.retire() })
			}
			var summaries []string
			ctx := operatorlog.WithClientOutput(t.Context(), false, func(text string) { summaries = append(summaries, text) })
			ref := bound.prepared.connectionRef(bound.connections[0])
			header := privateHeader(t, ref)
			d := publicVisitorDiagnostic{header: header, started: time.Now(), step: "reserve", summaryBudget: operatorlog.NewBudget(0, 1)}
			ctx = context.WithValue(ctx, publicVisitorDiagnosticKey{}, &d)
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			visitor, code := bound.reserveHTTP(ctx, ref, server, header, nil)
			if visitor != nil || code != tunnelv1.CapacityExceeded {
				t.Fatal("wire rejection changed", code)
			}
			d.finish(ctx, &tunnel.ProtocolError{Code: code})
			if draining {
				if d.refusal != "draining" || len(summaries) != 0 {
					t.Fatal("drain reported as overload", d.refusal, summaries)
				}
			} else if d.refusal != "http_pending" || len(summaries) != 1 || !strings.Contains(summaries[0], "1/1") {
				t.Fatal("capacity lost its resource and limit", d.refusal, summaries)
			}
		})
	}
}

func TestPublicVisitorDiagnosticSeesRequestStallAfterTLS(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	previousBudget := publicHTTPLogBudget
	log.SetOutput(&output)
	publicHTTPLogBudget = operatorlog.NewBudget(0, 1)
	t.Cleanup(func() {
		log.SetOutput(previous)
		publicHTTPLogBudget = previousBudget
	})
	entered := make(chan struct{})
	f := newPendingHTTPFixture(t, 1, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	v := f.mustOpen(t, 0, netip.MustParseAddr("192.0.2.10"))
	if err := v.handshake(t, false); err != nil {
		t.Fatal("fixture must complete TLS before stalling HTTP", err)
	}
	request, err := http.NewRequest(http.MethodGet, "https://"+f.source.prepared.managedHostname+"/private-path", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer unchanged-application")
	if err := request.Write(v.secure); err != nil {
		t.Fatal(err)
	}
	claimedAwait(t, entered)
	v.close()
	v.join(t)
	text := output.String()
	if !strings.Contains(text, "publisher http request") || !strings.Contains(text, "visitor_connection_id="+v.header.VisitorConnectionID) ||
		!strings.Contains(text, "last_progress=application_entered close_trigger=request_context_ended") ||
		strings.Contains(text, "headers_ms=") || strings.Contains(text, "/private-path") {
		t.Fatalf("publisher did not distinguish an application stall from TLS failure: %q", text)
	}
}

func TestPublicVisitorDiagnosticBoundsLogVolume(t *testing.T) {
	packets, err := peer.New(t.Context(), peer.Config{Key: [32]byte{1},
		Paths: [2]peer.Carrier{peer.NewCarrierSlot(), peer.NewCarrierSlot()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := packets.Close(); err != nil {
			t.Error(err)
		}
	})
	var socket *peer.Socket
	if peer.HostUDP {
		socket, err = peer.ListenSocket(t.Context(), "udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := socket.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	var output bytes.Buffer
	previous := log.Writer()
	previousBudget := publicVisitorLogBudget
	log.SetOutput(&output)
	publicVisitorLogBudget = operatorlog.NewBudget(0, 2)
	t.Cleanup(func() {
		log.SetOutput(previous)
		publicVisitorLogBudget = previousBudget
	})
	d := publicVisitorDiagnostic{header: tunnelv1.ServiceForwardingHeader{
		ServiceStreamHeader: tunnelv1.ServiceStreamHeader{
			VisitorConnectionID: "vc_test", PublicService: &tunnelv1.PublicServiceAdmission{},
		},
	}, started: time.Now(), step: "visitor_tls", transport: tunnel.TransportWSS, packets: packets, socket: socket}
	d.finish(t.Context(), nil)
	if output.Len() != 0 {
		t.Fatal("a normal visitor emitted new log lines")
	}
	for range 100 {
		d.finish(t.Context(), errors.New("private failure text"))
	}
	text := output.String()
	if strings.Count(text, "\n") != 2 || strings.Count(text, "visitor_connection_id=vc_test") != 2 ||
		!strings.Contains(text, "step=visitor_tls") || strings.Contains(text, "private failure text") {
		t.Fatalf("publisher log lost its bound or exposed a raw error: %q", text)
	}
	if !strings.Contains(text, "peer_selected_path=relay_a") {
		t.Fatal("publisher log lost the peer's selected path", text)
	}
	if socket != nil && (!strings.Contains(text, "socket_non_quic_queue_drops=0") ||
		!strings.Contains(text, "socket_ice_queue_drops=0")) {
		t.Fatal("publisher log lost socket-scoped receive drops", text)
	}
	for _, name := range []string{"relay_a", "relay_b", "direct"} {
		for _, field := range []string{"healthy=false", "sent_frames=0", "received_frames=0", "dropped_frames=0", "queue_drops=0", "unanswered_probes=0"} {
			if !strings.Contains(text, "peer_"+name+"_"+field) {
				t.Fatal("publisher log lost a bounded peer counter", name, field, text)
			}
		}
	}
}
