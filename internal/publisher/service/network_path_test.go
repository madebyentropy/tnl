package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/inspection"
	"github.com/madebyentropy/tnl/internal/publisher/demo"
	servicestream "github.com/madebyentropy/tnl/internal/publisher/service/stream"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestDemoPingRetiresHTTPConnectionForNextPathObservation(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "http1", true: "http2"}[h2], func(t *testing.T) {
			app := demo.New(demo.Options{Label: "test-publisher"})
			app.SetPublicURL("https://demo.example")
			f := newPendingHTTPFixture(t, 4, app)
			var previous string
			for i := range 3 {
				expired := i == 1
				client := newCompositionHTTPClient(t, f, uint8(i%2), h2, func(h *tunnelv1.ServiceForwardingHeader) {
					observed := time.Now()
					if expired {
						observed = observed.Add(-2 * muxsession.RTTMaxAge)
					}
					h.NetworkPath = &tunnelv1.ServiceNetworkPath{
						Version: 1, IngressRegion: "aws:us-east-1",
						IngressRelayTransport: "quic", IngressRelayRTTMillis: float64(i + 1),
						IngressRelayRTTObservedAt: observed,
					}
				})
				request, _ := http.NewRequestWithContext(f.ctx, http.MethodPost, "https://"+f.source.prepared.managedHostname+"/ping?challenge=fresh", nil)
				request.Header.Set("Authorization", "Bearer unchanged-application")
				response, err := client.roundTrip(request)
				if err != nil {
					t.Fatal(err)
				}
				var state demo.State
				err = json.NewDecoder(response.Body).Decode(&state)
				_, drainErr := io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				path := state.NetworkPath
				wantRTT := float64(i + 1)
				if expired {
					wantRTT = 0
				}
				if err != nil || drainErr != nil || response.StatusCode != http.StatusOK ||
					state.Challenge != "fresh" || path == nil || path.ToPublisher.IngressRelayRTTMillis != wantRTT ||
					path.VisitorConnectionID == previous || path.VisitorConnectionID != client.visitor.header.VisitorConnectionID {
					t.Fatal("ping did not use this visitor's current path", state, err, drainErr)
				}
				previous = path.VisitorConnectionID
				if expired {
					if reused, err := client.roundTrip(request.Clone(f.ctx)); err == nil {
						_ = reused.Body.Close()
						t.Fatal("demo left its expired observation connection reusable")
					}
					continue
				}
				for range 3 {
					reused, err := client.roundTrip(request.Clone(f.ctx))
					if err != nil {
						t.Fatal("fresh ping forced a new visitor connection", err)
					}
					var next demo.State
					err = json.NewDecoder(reused.Body).Decode(&next)
					_, drainErr := io.Copy(io.Discard, reused.Body)
					_ = reused.Body.Close()
					if err != nil || drainErr != nil || reused.StatusCode != http.StatusOK || next.Challenge != "fresh" ||
						next.RequestCount != state.RequestCount+1 || next.NetworkPath == nil ||
						next.NetworkPath.VisitorConnectionID != previous || next.NetworkPath.ToPublisher.IngressRelayRTTMillis != wantRTT {
						t.Fatal("reused ping lost its current path or response", next, err, drainErr)
					}
					state = next
				}
				client.visitor.close()
				client.visitor.join(t)
			}
		})
	}
}

func TestNetworkPathFollowsEachHTTPConnectionAndReplacement(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "http1", true: "http2"}[h2], func(t *testing.T) {
			paths := make(chan observability.NetworkPath, 16)
			summaries := make(chan inspection.Summary, 16)
			f := newPendingHTTPFixture(t, 4, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path, ok := observability.NetworkPathFromContext(r.Context())
				if !ok {
					t.Error("accepted request lost its network path")
				}
				if r.Header.Get("Tnl-Visitor-Connection-Id") != path.VisitorConnectionID ||
					r.Header.Get("Tnl-To-Publisher-Relay-Region") != path.ToPublisher.RelayRegion ||
					r.Header.Get("Tnl-To-Publisher-Publisher-Connection-Slot") != strconv.Itoa(int(path.ToPublisher.ConnectionSlot)) ||
					r.Header.Get("Tnl-Network-Path") != "" || r.Header.Get("Traceparent") != "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01" {
					t.Error("application path headers differ from accepted path", r.Header)
				}
				paths <- path
				_, _ = io.WriteString(w, "unchanged application response")
			}))
			visitor := f.source.prepared.managedVisitor
			f.source.prepared.managedVisitor = func(h tunnelv1.ServiceForwardingHeader, source netip.AddrPort, reserve func(context.Context) error) servicestream.Authentication {
				v := visitor(h, source, reserve).(servicestream.HTTPVisitor)
				frontend := v.Frontend.(HTTP)
				frontend.InspectionMode = inspection.SummaryMode
				frontend.ObserveSummary = func(s inspection.Summary) { summaries <- s }
				v.Frontend = frontend
				return v
			}
			open := func(slot uint8, region string) *compositionHTTPClient {
				return newCompositionHTTPClient(t, f, slot, h2, func(h *tunnelv1.ServiceForwardingHeader) {
					h.NetworkPath = &tunnelv1.ServiceNetworkPath{Version: 1, IngressRegion: "aws:us-east-1", RelayRegion: region}
				})
			}
			first, second := open(0, "aws:us-west-1"), open(1, "aws:us-east-1")
			request := func(c *compositionHTTPClient) observability.NetworkPath {
				t.Helper()
				r, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, "https://"+f.source.prepared.managedHostname+"/", nil)
				r.Header.Set("Authorization", "Bearer unchanged-application")
				r.Header.Set("Tnl-Network-Path", `{"relay_region":"forged"}`)
				r.Header.Set("Traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01")
				response, err := c.roundTrip(r)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || string(body) != "unchanged application response" {
					t.Fatal(string(body), err)
				}
				path := claimedAwait(t, paths)
				h := c.visitor.header
				d := path.ToPublisher
				if path.AccessPath != "public" || path.IngressRegion != "aws:us-east-1" || d.RelayRegion != h.NetworkPath.RelayRegion ||
					d.ConnectionSlot != h.ConnectionSlot || d.PublisherConnectionID != h.PublisherConnectionID ||
					path.VisitorConnectionID != h.VisitorConnectionID || d.RelayPublisherTransport != "wss" ||
					path.IngressID != h.PublicService.IngressID || d.RelayID != h.RelayID ||
					d.ConnectionAssignmentRevision != h.ConnectionAssignmentRevision || path.TraceParent == r.Header.Get("Traceparent") ||
					path.PublisherRTTMillis != 0 || path.FromPublisher != d {
					t.Error("request path was inferred, forged, or shared across connections", path, h)
				}
				return path
			}
			firstPath := request(first)
			summary := claimedAwait(t, summaries)
			if summary.NetworkPath == nil || *summary.NetworkPath != firstPath {
				t.Fatal("inspection replaced the immutable request snapshot with connection-start state", summary.NetworkPath, firstPath)
			}
			secondPath := request(second)
			if firstPath.VisitorConnectionID == secondPath.VisitorConnectionID || request(first).VisitorConnectionID != firstPath.VisitorConnectionID {
				t.Fatal("keep-alive requests did not retain their own connection path")
			}
			if h2 {
				var workers sync.WaitGroup
				for range 4 {
					workers.Go(func() { request(first) })
				}
				workers.Wait()
			}
			first.visitor.close()
			first.visitor.join(t)
			next := f.source.bound.connections
			next[0].PublisherConnectionId, _ = opaqueid.New(opaqueid.PublisherConnectionPrefix)
			next[0].ConnectionAssignmentRevision++
			if err := f.source.bound.ApplyHeartbeat(controlv1.ServiceRunState{
				ServiceId: f.source.prepared.Preparation.ServiceId, ServiceRunId: f.source.prepared.Preparation.ServiceRunId,
				RunNumber: f.source.prepared.Preparation.RunNumber, State: "ready", PublisherExpiresAt: time.Now().Add(time.Minute),
				PublisherConnections: []controlv1.ConnectionAssignment{next[0], next[1]},
			}); err != nil {
				t.Fatal(err)
			}
			f.current[0] = f.connect(t, 0)
			replacement := request(open(0, "aws:us-east-1"))
			if replacement.ToPublisher.PublisherConnectionID == firstPath.ToPublisher.PublisherConnectionID ||
				replacement.ToPublisher.ConnectionAssignmentRevision <= firstPath.ToPublisher.ConnectionAssignmentRevision {
				t.Fatal("reconnection reused stale path metadata")
			}
		})
	}
}

func TestNetworkPathOmitsExpiredIngressRTTOnRequestSnapshot(t *testing.T) {
	for _, age := range []time.Duration{time.Second, 2 * muxsession.RTTMaxAge, -time.Minute} {
		h := tunnelv1.ServiceForwardingHeader{NetworkPath: &tunnelv1.ServiceNetworkPath{IngressRelayRTTMillis: 3.5, IngressRelayRTTObservedAt: time.Now().Add(-age)}}
		h.PublicService = &tunnelv1.PublicServiceAdmission{}
		ctx := withNetworkPath(context.Background(), h)
		path, ok := observability.NetworkPathFromContext(ctx)
		if !ok || (path.ToPublisher.IngressRelayRTTMillis > 0) != (age == time.Second) {
			t.Fatal(age, path, ok)
		}
	}
}

func TestNetworkPathExpiresIngressRTTOnSameVisitor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := tunnelv1.ServiceForwardingHeader{
			PublicService: &tunnelv1.PublicServiceAdmission{},
			NetworkPath:   &tunnelv1.ServiceNetworkPath{IngressRelayTransport: "quic", IngressRelayRTTMillis: 3.5, IngressRelayRTTObservedAt: time.Now()},
		}
		ctx := withNetworkPath(t.Context(), h)
		first, _ := observability.NetworkPathFromContext(ctx)
		if first.ToPublisher.IngressRelayRTTMillis != 3.5 {
			t.Fatal(first)
		}
		time.Sleep(muxsession.RTTMaxAge + time.Nanosecond)
		later, _ := observability.NetworkPathFromContext(ctx)
		if later.ToPublisher.IngressRelayRTTMillis != 0 || !later.ToPublisher.IngressRelayRTTObservedAt.IsZero() || later.ToPublisher.IngressRelayTransport != "quic" {
			t.Fatal("long-lived visitor retained stale RTT or lost transport", later)
		}
	})
}
