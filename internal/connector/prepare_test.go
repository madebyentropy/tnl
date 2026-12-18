package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/connector/kubeconfig"
	connectorruntime "github.com/madebyentropy/tnl/internal/connector/runtime"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	"github.com/madebyentropy/tnl/internal/connector/workload"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func connectionPreparationFixture(t *testing.T) (*connectorConnectionBackend, controlv1.ServiceSummary) {
	t.Helper()
	service := controlv1.ServiceSummary{Id: "svc_" + strings.Repeat("s", 22), Enabled: true, Protocol: controlv1.ServiceProtocolHTTP, Endpoint: &controlv1.ServiceEndpoint{Hostname: "api.example.test", Port: 443}}
	lifetime, cancel := context.WithCancel(t.Context())
	b := &connectorConnectionBackend{
		scope: connectorruntime.Context{Services: []string{"api"}}, parentPID: 1,
		connectorConnectionSession: connectorConnectionSession{deadline: time.Now().Add(time.Hour)},
		project:                    projectConfiguration{Project: clientproject.Project{Config: config.TNL{Services: config.Services{"api": {Protocol: new("http")}}}}},
		services:                   map[string]controlv1.ServiceSummary{"api": service}, listeners: map[string]*ownedServiceListener{},
		lifetime: lifetime, cancel: cancel,
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := b.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return b, service
}

func TestConnectionPreparationTransitions(t *testing.T) {
	for _, ready := range []bool{false, true} {
		name := "startup-failure"
		if ready {
			name = "failure-after-ready"
		}
		t.Run(name, func(t *testing.T) {
			b, service := connectionPreparationFixture(t)
			p := &servicePreparation{service: service, state: preparingService{}}
			owner := &ownedServiceListener{attempt: p}
			b.listeners["api"] = owner
			b.publishLocked()
			if _, err := b.Prepared("api"); !errors.Is(err, connectorruntime.ErrUnprepared) {
				t.Fatal("starting attempt was published", err)
			}
			if ready {
				if err := b.publishServiceLocked("api", owner, p, &servingService{connection: connectorruntime.Connection{Schema: 1, Protocol: "http", Host: "127.0.0.1", Port: 25443}}, serviceKubeconfig{}, nil); err != nil {
					t.Fatal(err)
				}
				if _, err := b.Prepared("api"); err != nil {
					t.Fatal("successful attempt was not published", err)
				}
			}
			failure := errors.New("transport failed")
			b.finishPreparationLocked("api", owner, p, failure)
			if _, err := p.result(); !errors.Is(err, failure) {
				t.Fatal("attempt lost its failure", err)
			}
			_, err := b.Prepared("api")
			if ready && (!errors.Is(err, failure) || !errors.Is(err, connectorruntime.ErrUnavailable)) || !ready && !errors.Is(err, connectorruntime.ErrUnprepared) {
				t.Fatal("prepared failure contract changed", err)
			}
			b.finishPreparationLocked("api", owner, p, errors.New("later cleanup failure"))
			if _, err := p.result(); !errors.Is(err, failure) {
				t.Fatal("terminal failure was overwritten", err)
			}
			if err := b.publishServiceLocked("api", owner, p, &servingService{}, serviceKubeconfig{}, nil); !errors.Is(err, connectorruntime.ErrUnprepared) {
				t.Fatal("failed attempt returned to serving", err)
			}
		})
	}
}

func TestConnectionPreparationRejectsStalePublication(t *testing.T) {
	for _, scenario := range []string{"listener", "attempt", "service", "protocol", "endpoint", "closed", "session"} {
		t.Run(scenario, func(t *testing.T) {
			b, service := connectionPreparationFixture(t)
			p := &servicePreparation{service: service, state: preparingService{}}
			owner := &ownedServiceListener{attempt: p}
			b.listeners["api"] = owner
			switch scenario {
			case "listener":
				b.listeners["api"] = &ownedServiceListener{attempt: &servicePreparation{service: service, state: preparingService{}}}
			case "attempt":
				owner.attempt = &servicePreparation{service: service, state: preparingService{}}
			case "service":
				service.Id = "svc_" + strings.Repeat("n", 22)
				b.services["api"] = service
			case "protocol":
				service.Protocol = controlv1.Postgres
				b.services["api"] = service
			case "endpoint":
				endpoint := *service.Endpoint
				endpoint.Hostname = "another.example.test"
				service.Endpoint = &endpoint
				b.services["api"] = service
			case "closed":
				b.closed = true
			case "session":
				b.workload = &workload.Client{}
			}
			if err := b.publishServiceLocked("api", owner, p, &servingService{}, serviceKubeconfig{}, nil); !errors.Is(err, connectorruntime.ErrUnprepared) {
				t.Fatal("stale preparation was published", err)
			}
			if _, starting := p.state.(preparingService); !starting {
				t.Fatal("rejected publication changed the attempt")
			}
			b.publishLocked()
			if _, err := b.Prepared("api"); !errors.Is(err, connectorruntime.ErrUnprepared) {
				t.Fatal("stale transport reached prepared readers", err)
			}
		})
	}
}

func TestConnectionPreparationNewTransportIdentity(t *testing.T) {
	b, service := connectionPreparationFixture(t)
	owner := &ownedServiceListener{}
	b.listeners["api"] = owner
	var first string
	for range 2 {
		p := &servicePreparation{service: service, state: preparingService{}}
		owner.attempt = p
		serving := &servingService{connection: connectorruntime.Connection{Schema: 1, Protocol: "http", Host: "127.0.0.1", Port: 25443}}
		if err := b.publishServiceLocked("api", owner, p, serving, serviceKubeconfig{}, nil); err != nil {
			t.Fatal(err)
		}
		connection, err := b.Prepared("api")
		if err != nil || connection.TransportID == "" || connection.TransportID == first || connection.Port != 25443 {
			t.Fatal("replacement reused transport identity or changed local address", connection, err)
		}
		first = connection.TransportID
		// an old completion cannot invalidate the replacement's publication.
		stale := &servicePreparation{service: service, state: &servingService{}}
		b.finishPreparationLocked("api", owner, stale, errors.New("old transport stopped"))
		if _, err := b.Prepared("api"); err != nil {
			t.Fatal("stale completion invalidated the current transport", err)
		}
	}
}

func TestPublisherPinIsolationAndWithdrawal(t *testing.T) {
	b, service := connectionPreparationFixture(t)
	requests := []connectorruntime.Request{
		{Service: "api"}, {Service: "api", Publisher: "p-abcdefghijkl"}, {Service: "api", Publisher: "p-abcdefghijkm"},
	}
	for i, request := range requests {
		key, err := request.ListenerKey()
		if err != nil {
			t.Fatal(err)
		}
		p := &servicePreparation{service: service, state: preparingService{}}
		owner := &ownedServiceListener{attempt: p}
		b.listeners[key] = owner
		serving := &servingService{authorizedUntil: time.Now().Add(time.Minute), connection: connectorruntime.Connection{
			Schema: 1, Protocol: "http", Host: "127.0.0.1", Port: 25443 + i, Publisher: request.Publisher,
		}}
		if err := b.publishServiceLocked(key, owner, p, serving, serviceKubeconfig{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for i, request := range requests {
		got, err := connectorruntime.PrepareSnapshot(t.Context(), b, request)
		if err != nil || got.Connection.Port != 25443+i || got.Connection.Publisher != request.Publisher {
			t.Fatal("warm listener crossed publisher selections", err)
		}
	}
	const key = "api@p-abcdefghijkl"
	b.withdrawPeer(key, b.listeners[key].attempt, time.Now().Add(time.Hour))
	for i, request := range requests {
		got, err := connectorruntime.PrepareSnapshot(t.Context(), b, request)
		if i == 1 {
			if !errors.Is(err, connectorruntime.ErrUnavailable) || got.Connection.Port != 0 {
				t.Fatal("withdrawing publisher still admitted new work", err)
			}
		} else if err != nil || got.Connection.Port != 25443+i || got.Connection.Handoff != nil {
			t.Fatal("withdrawal interrupted another publisher", err)
		}
	}
}

func TestWorkloadPinChecksNamedBindingOnEveryResolution(t *testing.T) {
	const pin = "p-abcdefghijkl"
	var calls atomic.Int32
	b := connectionBackendFixture(t, func(w http.ResponseWriter, r *http.Request, session authorityv1.WorkloadSession) {
		var body struct {
			Publisher string                               `json:"publisher"`
			Source    controlv1.VisitorTokenWorkloadSource `json:"source"`
		}
		if r.URL.Path != "/v1/projects/project/deployments/production/services/api/select" || r.URL.Query().Get("team_id") != session.TeamId ||
			json.NewDecoder(r.Body).Decode(&body) != nil || body.Publisher != pin || body.Source.Credential != session.Credential {
			t.Error("workload escaped its named selection")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		run := controlv1.ServiceSelection{Publisher: new(pin), ServiceId: session.ServiceIds[0], Subject: session.Subject,
			ServiceRunId: "srun_" + strings.Repeat("s", 22), Protocol: controlv1.ServiceProtocolHTTP, RunNumber: 1, TrustRevision: 1,
			ExpiresAt: time.Now().Add(time.Minute), Endpoint: &controlv1.ServiceEndpoint{Hostname: "api.example.test", Port: 443}}
		switch calls.Add(1) {
		case 2:
			run.Publisher = new("p-abcdefghijkm")
		case 3:
			run.ServiceId = session.ServiceIds[1]
		case 4:
			run.Subject.WorkloadSessionId = new("wls_" + strings.Repeat("b", 22))
		}
		_ = json.NewEncoder(w).Encode(run)
	})
	control, err := connectorstream.NewWorkloadPublisherControl(b.workload, "production", "api", pin)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close(t.Context())
	for i := range 5 {
		run, err := control.ResolveService(t.Context(), b.services["api"].Id)
		if i == 0 || i == 4 {
			if err != nil || !run.Pinned {
				t.Fatal("workload lost its pin", err)
			}
		} else if err == nil || run.ServiceRunID != "" {
			t.Fatal("accepted a substituted publisher, service or subject", i)
		}
	}
}

func TestConnectionHandoffKeepsListenerAndFencesStaleWithdrawals(t *testing.T) {
	b, service := connectionPreparationFixture(t)
	owner := &ownedServiceListener{}
	b.listeners["api"] = owner
	prepare := func() *servicePreparation {
		p := &servicePreparation{service: service, state: preparingService{}}
		owner.attempt = p
		serving := &servingService{connection: connectorruntime.Connection{Schema: 1, Protocol: "http", Host: "127.0.0.1", Port: 25443}}
		if err := b.publishServiceLocked("api", owner, p, serving, serviceKubeconfig{}, nil); err != nil {
			t.Fatal(err)
		}
		return p
	}
	first := prepare()
	before, err := b.Prepared("api")
	if err != nil || before.Handoff != nil {
		t.Fatal(err)
	}
	for i, until := range []time.Time{time.Now().Add(time.Hour), time.Now().Add(-time.Second)} {
		b.withdrawPeer("api", first, until)
		after, err := b.Prepared("api")
		if err != nil || after.Handoff == nil || after.Handoff.Sequence != int64(i+1) || !after.Handoff.DrainUntil.Equal(until) ||
			after.TransportID != before.TransportID || after.Port != before.Port || !after.ExpiresAt.Equal(before.ExpiresAt) || *after.SSL != *before.SSL {
			t.Fatal("withdrawal changed the listener, trust or authority", err)
		}
		after.Handoff.Sequence = 999
	}
	prepare()
	b.withdrawPeer("api", first, time.Now())
	next, err := b.Prepared("api")
	if err != nil || next.Handoff != nil || next.TransportID == before.TransportID {
		t.Fatal("old withdrawal retired the replacement listener", err)
	}
}

func TestConnectionPreparationPublicationSessionFence(t *testing.T) {
	for _, scenario := range []string{"current", "old-session", "unapproved-service"} {
		t.Run(scenario, func(t *testing.T) {
			b := connectionBackendFixture(t, func(w http.ResponseWriter, r *http.Request, _ authorityv1.WorkloadSession) {
				t.Error("publication performed network work", r.URL.Path)
				w.WriteHeader(500)
			})
			session, err := b.workload.Session()
			if err != nil {
				t.Fatal(err)
			}
			service := b.services["api"]
			serving := &servingService{sessionID: session.Id, connection: connectorruntime.Connection{Schema: 1}}
			switch scenario {
			case "old-session":
				serving.sessionID = "wls_" + strings.Repeat("o", 22)
			case "unapproved-service":
				service.Id = "svc_" + strings.Repeat("u", 22)
				b.services["api"] = service
			}
			p := &servicePreparation{service: service, state: preparingService{}}
			owner := &ownedServiceListener{attempt: p}
			b.listeners["api"] = owner
			err = b.publishServiceLocked("api", owner, p, serving, serviceKubeconfig{}, b.workload)
			if scenario == "current" {
				if err != nil {
					t.Fatal(err)
				}
				connection, err := b.Prepared("api")
				if err != nil || !connection.ExpiresAt.Equal(session.LeaseExpiresAt) {
					t.Fatal("publication lost the current session's lease fence", err)
				}
			} else if !errors.Is(err, connectorruntime.ErrUnprepared) {
				t.Fatal("publication escaped the exact session/service fence", err)
			}
		})
	}
}

func TestConnectionPreparationRetainsKubeconfigForRepair(t *testing.T) {
	b, service := connectionPreparationFixture(t)
	service.Protocol = controlv1.Kubernetes
	b.services["api"] = service
	kube := serviceKubeconfig{result: kubeconfig.Result{File: "owned-kubeconfig", Context: "owned-context"}}
	p := &servicePreparation{service: service, state: preparingService{}}
	owner := &ownedServiceListener{attempt: p, kube: kube}
	b.listeners["api"] = owner
	if _, ok := owner.kubeconfig(); ok {
		t.Fatal("starting replacement exposed the previous kubeconfig")
	}
	if err := b.publishServiceLocked("api", owner, p, &servingService{}, kube, nil); err != nil {
		t.Fatal(err)
	}
	b.finishPreparationLocked("api", owner, p, errors.New("transport failed"))
	if retained, ok := owner.kubeconfig(); !ok || retained.result.File != kube.result.File || retained.result.Context != kube.result.Context || b.Kubeconfig() != kube.result.File {
		t.Fatal("transport failure discarded the kubeconfig needed for credential repair")
	}
}

type preparationListener struct {
	net.Listener
	closes atomic.Int32
}

func (l *preparationListener) Close() error {
	l.closes.Add(1)
	return l.Listener.Close()
}

func TestConnectionPreparationInvalidResolvedRunClosesAdapterOnce(t *testing.T) {
	for _, revision := range []int64{0, -1} {
		t.Run(strconv.FormatInt(revision, 10), func(t *testing.T) {
			b, service := connectionPreparationFixture(t)
			var closes atomic.Int32
			var cleanupFailure error
			if revision < 0 {
				cleanupFailure = errors.Join(context.Canceled, errors.New("adapter cleanup failed"))
			}
			control, err := connectorstream.NewControlWithConfig(connectorstream.ControlConfig{
				Resolve: func(context.Context, string) (connectorstream.Run, error) {
					return connectorstream.Run{Protocol: string(service.Protocol), Endpoint: service.Endpoint, TrustRevision: revision}, nil
				},
				Signer: func(context.Context, string) (connectorstream.Signer, error) {
					t.Error("invalid resolved run reached signer preparation")
					return connectorstream.Signer{}, connectorstream.ErrServiceConnection
				},
				Pair: func(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPair, error) {
					t.Error("invalid resolved run reached pair preparation")
					return controlv1.ConnectorPeerPair{}, connectorstream.ErrServiceConnection
				},
				RenewPair: func(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
					t.Error("invalid resolved run reached pair renewal")
					return controlv1.ConnectorPeerPairRenewal{}, connectorstream.ErrServiceConnection
				},
				RebindPair: func(context.Context, string, string, controlv1.ConnectorPeerPairRebindRequest) (controlv1.ConnectorPeerPairRebindState, error) {
					t.Error("invalid resolved run reached pair rebind")
					return controlv1.ConnectorPeerPairRebindState{}, connectorstream.ErrServiceConnection
				},
				RetirePair: func(context.Context, string, string, controlv1.ConnectorPeerPairRetireRequest) (controlv1.ConnectorPeerPairRetirement, error) {
					t.Error("invalid resolved run reached pair retirement")
					return controlv1.ConnectorPeerPairRetirement{}, connectorstream.ErrServiceConnection
				},
				Permission: func(context.Context, string) (controlv1.VisitorTokenResponse, error) {
					t.Error("invalid resolved run reached visitor permission")
					return controlv1.VisitorTokenResponse{}, connectorstream.ErrServiceConnection
				},
				Close: func(cleanup context.Context) error {
					closes.Add(1)
					if _, bounded := cleanup.Deadline(); cleanup.Err() != nil || !bounded {
						t.Error("early adapter cleanup lost its independent deadline")
					}
					return cleanupFailure
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			p, err := b.prepareListener(t.Context(), "api", nil, service, nil, control, "")
			if p != nil || !errors.Is(err, connectorruntime.ErrUnavailable) || !errors.Is(err, connectorstream.ErrServiceConnection) {
				t.Fatal("invalid resolved run changed the startup failure", err)
			}
			if cleanupFailure != nil {
				var cleanup *connectorstream.CleanupError
				if !errors.Is(err, cleanupFailure) || !errors.As(err, &cleanup) {
					t.Error("early adapter cleanup lost its failure", err)
				}
			}
			if closes.Load() != 1 {
				t.Error("invalid resolved run did not close its adapter exactly once", closes.Load())
			}
			if len(b.listeners) != 0 {
				t.Error("invalid resolved run acquired listener ownership")
			}
			if err := b.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if closes.Load() != 1 {
				t.Error("owner shutdown changed the adapter close count", closes.Load())
			}
		})
	}
}

func TestConnectionPreparationFailureJoinsResourcesAndReusesListener(t *testing.T) {
	for _, scenario := range []string{"selection", "endpoint", "startup", "canceled", "replacement"} {
		t.Run(scenario, func(t *testing.T) {
			b, service := connectionPreparationFixture(t)
			failure := errors.New("preparation failed")
			entered, closed := make(chan struct{}), make(chan struct{})
			var closes atomic.Int32
			control, err := connectorstream.NewControlWithConfig(connectorstream.ControlConfig{
				Resolve: func(context.Context, string) (connectorstream.Run, error) {
					if scenario == "selection" {
						return connectorstream.Run{}, failure
					}
					endpoint := *service.Endpoint
					if scenario == "endpoint" {
						endpoint.Hostname = "another.example.test"
					}
					return connectorstream.Run{Protocol: "http", Endpoint: &endpoint, TrustRevision: 1}, nil
				},
				Signer: func(ctx context.Context, _ string) (connectorstream.Signer, error) {
					close(entered)
					if scenario == "canceled" {
						<-ctx.Done()
					}
					return connectorstream.Signer{}, failure
				},
				Pair: func(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPair, error) {
					t.Error("failed preparation reached pair creation")
					return controlv1.ConnectorPeerPair{}, failure
				},
				RenewPair: func(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
					t.Error("failed preparation reached pair renewal")
					return controlv1.ConnectorPeerPairRenewal{}, failure
				},
				RebindPair: func(context.Context, string, string, controlv1.ConnectorPeerPairRebindRequest) (controlv1.ConnectorPeerPairRebindState, error) {
					t.Error("failed preparation reached pair rebind")
					return controlv1.ConnectorPeerPairRebindState{}, failure
				},
				RetirePair: func(context.Context, string, string, controlv1.ConnectorPeerPairRetireRequest) (controlv1.ConnectorPeerPairRetirement, error) {
					t.Error("failed preparation reached pair retirement")
					return controlv1.ConnectorPeerPairRetirement{}, failure
				},
				Permission: func(context.Context, string) (controlv1.VisitorTokenResponse, error) {
					t.Error("failed preparation reached visitor permission")
					return controlv1.VisitorTokenResponse{}, failure
				},
				Close: func(context.Context) error { closes.Add(1); close(closed); return nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			var previous *ownedServiceListener
			var base *preparationListener
			oldCanceled, release := make(chan struct{}), make(chan struct{})
			if scenario == "replacement" {
				listener, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				base = &preparationListener{Listener: listener}
				oldCtx, cancel := context.WithCancel(b.lifetime)
				old := &servicePreparation{service: service, state: &servingService{connection: connectorruntime.Connection{Schema: 1, TransportID: "ctg_aaaaaaaaaaaaaaaaaaaaaa"}}, cancel: cancel, done: make(chan struct{})}
				previous = &ownedServiceListener{listener: connectorruntime.NewListenerSwitch(base), attempt: old, kube: serviceKubeconfig{result: kubeconfig.Result{File: "retained-kubeconfig", Context: "retained-context"}}}
				b.listeners["api"] = previous
				b.publishLocked()
				if _, err := b.Prepared("api"); err != nil {
					t.Fatal("old transport was not initially published", err)
				}
				generation := previous.listener.Next()
				b.workers.Go(func() {
					defer close(old.done)
					<-oldCtx.Done()
					close(oldCanceled)
					<-release
					_ = generation.Close()
				})
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := b.prepareListener(ctx, "api", previous, service, nil, control, ""); done <- err }()
			if scenario == "replacement" {
				<-oldCanceled
				if _, err := b.Prepared("api"); !errors.Is(err, connectorruntime.ErrUnprepared) {
					t.Error("old transport stayed published during replacement", err)
				}
				select {
				case <-entered:
					t.Error("replacement started before old cleanup joined")
				default:
				}
				close(release)
			}
			if scenario == "canceled" {
				<-entered
				cancel()
			}
			if err := <-done; err == nil || scenario != "endpoint" && scenario != "canceled" && !errors.Is(err, failure) || scenario == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatal("preparation failure changed", err)
			}
			select {
			case <-closed:
			default:
				t.Fatal("preparation returned before adapter cleanup joined")
			}
			if closes.Load() != 1 {
				t.Fatal("adapter was not closed exactly once", closes.Load())
			}
			if _, err := b.Prepared("api"); !errors.Is(err, connectorruntime.ErrUnprepared) {
				t.Fatal("failed startup published serving data", err)
			}
			if previous != nil {
				owner := b.listeners["api"]
				if owner != previous || owner.listener.Addr().String() != base.Addr().String() || base.closes.Load() != 0 || owner.kube.result.File != "retained-kubeconfig" {
					t.Fatal("replacement lost reusable listener or Kubernetes ownership")
				}
			}
			address := ""
			if owner := b.listeners["api"]; owner != nil {
				address = owner.listener.Addr().String()
			}
			if err := b.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if closes.Load() != 1 || base != nil && base.closes.Load() != 1 {
				t.Fatal("owner shutdown closed resources more than once")
			}
			if address != "" {
				listener, err := net.Listen("tcp4", address)
				if err != nil {
					t.Fatal("failed preparation leaked its local listener", err)
				}
				_ = listener.Close()
			}
		})
	}
}
