package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/relay"
	serverhttp "github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPeerPacketLogFieldsKeepPeerAndSocketCountersSeparate(t *testing.T) {
	packets := ingress.PeerPacketStats{PacketStats: peer.PacketStats{SelectedPath: peer.Direct},
		Socket: peer.SocketStats{NonQUICQueueDrops: 7, ICEQueueDrops: 11, RelayQueueDrops: 31}}
	packets.Healthy[peer.Direct] = true
	packets.Paths[peer.Direct] = peer.PathStats{SentFrames: 13, ReceivedFrames: 17,
		DroppedFrames: 19, QueueDrops: 23, UnansweredProbes: 29}
	fields := appendPeerPacketLogFields(nil, packets)
	if len(fields) != 22 {
		t.Fatal("peer diagnostics grew beyond their fixed field set", len(fields))
	}
	got := make(map[string]string)
	for _, field := range fields {
		got[field.Key] = field.Value.String()
	}
	for key, value := range map[string]string{
		"peer_selected_path":            "direct",
		"socket_non_quic_queue_drops":   "7",
		"socket_ice_queue_drops":        "11",
		"socket_relay_queue_drops":      "31",
		"peer_direct_healthy":           "true",
		"peer_direct_sent_frames":       "13",
		"peer_direct_received_frames":   "17",
		"peer_direct_dropped_frames":    "19",
		"peer_direct_queue_drops":       "23",
		"peer_direct_unanswered_probes": "29",
		"peer_relay_a_healthy":          "false",
		"peer_relay_b_dropped_frames":   "0",
	} {
		if got[key] != value {
			t.Error("peer diagnostic lost its exact counter", key, got[key], value)
		}
	}
}

func TestRelayPeerForwardingReportKeepsScopeBudgetAndObserverOrder(t *testing.T) {
	cause, header, physical := peerCommandDiagnostic(t)
	var diagnostic *relay.ForwardingError
	if !errors.As(cause, &diagnostic) || !errors.Is(diagnostic.ForwardingCleanup(), physical) {
		t.Fatal("real peer command lost its physical cleanup diagnostic")
	}
	metrics := observability.New("relay")
	defer metrics.Shutdown(t.Context())
	ctx := observability.WithMetrics(t.Context(), metrics)
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	calls := 0
	d := &daemon{observeOperationalReport: func(report operationalReport) {
		calls++
		if !strings.Contains(output.String(), "forwarding_scope=peer_connection") || !strings.Contains(output.String(), "reason=") {
			t.Error("observer preceded production peer reporting")
		}
		if report.peer != header.Peer.PeerID || report.peerRevision != header.Peer.Revision ||
			report.peerMode != string(header.Peer.Mode) || report.visitor != "" ||
			report.service != header.ServiceID || report.run != header.ServiceRunID || report.number != header.RunNumber ||
			report.ingressRun != header.PublicService.IngressRunID || report.relayRun != header.RelayRunID ||
			report.publisher != header.PublisherConnectionID || report.assignmentRevision != header.ConnectionAssignmentRevision ||
			report.phase != "open" || len(report.cleanup.nodes) == 0 || len(report.copyResult.nodes) != 0 {
			t.Error("peer report borrowed a visitor or lost connection and cleanup scope")
		}
		// changing the detached projection cannot change the original cause.
		report.peer, report.cleanup.nodes[0].kind = "changed", "changed"
	}}
	budget := operatorlog.NewBudget(0, 1)
	d.reportRelayForwarding(ctx, budget, cause)
	d.reportRelayForwarding(ctx, budget, cause)
	if calls != 1 || strings.Count(output.String(), "reason=") != 1 || !errors.Is(cause, physical) {
		t.Fatal("peer report bypassed its budget or mutated production reporting")
	}
	for _, forbidden := range []string{header.VisitorConnectionID, "visitor_connection_id=", "private-close-material", "diagnostic_sample="} {
		if strings.Contains(output.String(), forbidden) {
			t.Fatalf("peer log contains forbidden %q: %s", forbidden, output.String())
		}
	}
	if !strings.Contains(output.String(), "peer_id="+header.Peer.PeerID) ||
		!strings.Contains(output.String(), "peer_mode="+string(header.Peer.Mode)) {
		t.Fatal("peer log omitted its exact peer scope")
	}
	families, err := metrics.Gather()
	if err != nil {
		t.Fatal(err)
	}
	delivered, dropped := false, false
	for _, family := range families {
		if family.GetName() != "tnl_diagnostic_samples_total" {
			continue
		}
		for _, point := range family.Metric {
			labels := make(map[string]string)
			for _, label := range point.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["tnl_operation"] != string(observability.RelayPeerClose) || point.GetCounter().GetValue() != 1 {
				t.Fatal("peer report used the visitor diagnostic budget label")
			}
			delivered = delivered || labels["tnl_event"] == "delivered"
			dropped = dropped || labels["tnl_event"] == "dropped"
		}
	}
	if !delivered || !dropped {
		t.Fatal("peer diagnostic budget lost its delivered or dropped count")
	}
}

// decode through the serving acceptor; only the final stream close is injected.
func peerCommandDiagnostic(t *testing.T) (error, tunnelv1.ServiceForwardingHeader, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	header := tunnelv1.ServiceForwardingHeader{ServiceStreamHeader: tunnelv1.ServiceStreamHeader{
		ProtocolVersion: tunnelv1.Version, Kind: tunnelv1.ServicePeerCarrierStream,
		ServiceID: "svc_aaaaaaaaaaaaaaaaaaaaaa", ServiceRunID: "srun_aaaaaaaaaaaaaaaaaaaaaa", RunNumber: 3,
		PublisherConnectionID: "pc_aaaaaaaaaaaaaaaaaaaaaa", ConnectionAssignmentRevision: 4,
		VisitorConnectionID: "vc_bbbbbbbbbbbbbbbbbbbbbb", ExpiresAt: time.Now().Add(time.Minute),
		PublicService: &tunnelv1.PublicServiceAdmission{IngressID: "ingress-a", IngressRunID: "ir_aaaaaaaaaaaaaaaaaaaaaa", IngressLeaseRevision: 1},
	}, RelayServiceID: "relay-a", RelayID: "relay-process-a", RelayRunID: "rr_aaaaaaaaaaaaaaaaaaaaaa", RelayLeaseRevision: 1, ServingUntil: time.Now().Add(time.Minute)}
	header.Peer = &tunnelv1.ServicePeerOffer{Mode: tunnelv1.ServicePeerReserve, ServerName: "app.example",
		PeerID: tunnelv1.IngressPeerPrefix + "aaaaaaaaaaaaaaaaaaaaaa", Revision: 2,
		Authority: &tunnelv1.VisitorSourceAuthority{ServiceID: header.ServiceID, ServiceRunID: header.ServiceRunID, RunNumber: header.RunNumber,
			EndpointRevision: 1, IngressID: header.PublicService.IngressID, IngressRunID: header.PublicService.IngressRunID,
			IngressLeaseRevision: 1, VisitorPolicyRevision: 1, ValidUntil: time.Now().Add(time.Minute).Unix(), MAC: bytes.Repeat([]byte{1}, 32)}}
	var control, command bytes.Buffer
	secret := strings.Repeat("s", 32)
	if err := tunnelv1.WriteControl(&control, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version, Role: tunnelv1.Ingress, Credential: secret}); err != nil {
		t.Fatal(err)
	}
	if _, err := tunnelv1.WriteServiceOpening(&command, header); err != nil {
		t.Fatal(err)
	}
	physical := errors.New("private-close-material")
	streams := make(chan muxsession.Stream, 2)
	streams <- &peerReportStream{Reader: bytes.NewReader(control.Bytes()), done: make(chan struct{})}
	streams <- &peerReportStream{Reader: bytes.NewReader(command.Bytes()), done: make(chan struct{}), failure: physical}
	session := &peerReportSession{streams: streams, done: make(chan struct{})}
	secrets, err := serverhttp.NewBearerSecrets(secret, "")
	if err != nil {
		t.Fatal(err)
	}
	reports := make(chan error, 1)
	acceptor, err := relay.NewForwardingAcceptor(relay.ForwardingAcceptorConfig{
		ServiceRegistry: relay.NewServiceRegistry(), CurrentLease: func() relayv1.RelayLease { return relayv1.RelayLease{} },
		StreamCapacity: 1, ClusterSecrets: secrets, Report: func(err error) { reports <- err },
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- acceptor.Accept(ctx, session) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("join peer report owner", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("peer report owner did not join")
		}
	}()
	select {
	case cause := <-reports:
		return cause, header, physical
	case <-ctx.Done():
		t.Fatal("peer command did not report")
		return nil, header, physical
	}
}

type peerReportSession struct {
	muxsession.Session
	streams chan muxsession.Stream
	done    chan struct{}
	once    sync.Once
}

func (s *peerReportSession) AcceptStream(ctx context.Context) (muxsession.Stream, error) {
	select {
	case stream := <-s.streams:
		return stream, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-s.done:
		return nil, muxsession.ErrClosed
	}
}
func (s *peerReportSession) Close() error          { s.once.Do(func() { close(s.done) }); return nil }
func (s *peerReportSession) Done() <-chan struct{} { return s.done }
func (*peerReportSession) Err() error              { return muxsession.ErrClosed }

type peerReportStream struct {
	*bytes.Reader
	done    chan struct{}
	once    sync.Once
	failure error
}

func (s *peerReportStream) Read(p []byte) (int, error) {
	if s.Reader.Len() != 0 {
		return s.Reader.Read(p)
	}
	<-s.done
	return 0, io.EOF
}
func (*peerReportStream) Write(p []byte) (int, error)      { return len(p), nil }
func (s *peerReportStream) Close() error                   { s.once.Do(func() { close(s.done) }); return s.failure }
func (s *peerReportStream) Reset(uint32) error             { return s.Close() }
func (*peerReportStream) CloseWrite() error                { return nil }
func (*peerReportStream) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*peerReportStream) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*peerReportStream) SetDeadline(time.Time) error      { return nil }
func (*peerReportStream) SetReadDeadline(time.Time) error  { return nil }
func (*peerReportStream) SetWriteDeadline(time.Time) error { return nil }
