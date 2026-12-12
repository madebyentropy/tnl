package ingress

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type budgetConnectAttempt struct {
	target            relayTarget
	stopping, release chan struct{}
}

type budgetRelayConnector struct{ attempts chan *budgetConnectAttempt }

func (*budgetRelayConnector) Credential() string { return forwardingClusterSecret }
func (c *budgetRelayConnector) Connect(ctx context.Context, target relayTarget) (muxsession.Session, error) {
	attempt := &budgetConnectAttempt{target: target, stopping: make(chan struct{}), release: make(chan struct{})}
	c.attempts <- attempt
	<-ctx.Done()
	close(attempt.stopping)
	<-attempt.release
	return nil, context.Cause(ctx)
}

func TestForwarderRelayBudgetIncludesSetupAndReplacementCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connector := &budgetRelayConnector{attempts: make(chan *budgetConnectAttempt, 2)}
		forwarder := newForwarder(connector)
		forwarder.relayConnectionLimit = 1
		first := relayTarget{relayServiceID: "service", relayID: "relay", relayRunID: "old", relayLeaseRevision: 1}
		open := func(target relayTarget) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, _, _, err := forwarder.session(t.Context(), target)
				done <- err
			}()
			return done
		}
		firstDone := open(first)
		old := <-connector.attempts
		if snapshot := forwarder.PoolSnapshot(); snapshot.RelayConnections != 1 {
			t.Fatal("setup was not charged", snapshot)
		}
		replacement := first
		replacement.relayRunID, replacement.relayLeaseRevision = "replacement", 2
		replacementDone := open(replacement)
		<-old.stopping
		synctest.Wait()
		_, _, _, err := forwarder.session(t.Context(), relayTarget{relayID: "unrelated"})
		var rejected *tunnel.ProtocolError
		if !errors.As(err, &rejected) || rejected.Code != tunnelv1.CapacityExceeded {
			t.Fatal("retiring setup returned capacity before physical join", err)
		}
		if snapshot := forwarder.PoolSnapshot(); snapshot.RelayConnections != 1 {
			t.Fatal("retiring setup disappeared from accounting", snapshot)
		}
		select {
		case <-connector.attempts:
			t.Fatal("replacement or unrelated target exceeded the physical connection budget")
		default:
		}
		close(old.release)
		if err := <-firstDone; !errors.Is(err, context.Canceled) {
			t.Fatal("superseded setup did not cancel", err)
		}
		next := <-connector.attempts
		if next.target != replacement {
			t.Fatal("wrong replacement", next.target)
		}
		closed := make(chan error, 1)
		go func() { closed <- forwarder.Close() }()
		<-next.stopping
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("pool close returned before replacement setup joined")
		default:
		}
		close(next.release)
		<-replacementDone
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if snapshot := forwarder.PoolSnapshot(); snapshot.RelayConnections != 0 {
			t.Fatal("joined pool retained capacity", snapshot)
		}
	})
}

func TestForwarderRelayBudgetKeepsExistingSessionUsable(t *testing.T) {
	material := newForwardingTestMaterial(t)
	requests := make(chan restorationPoolRequest, 2)
	server := startForwardingTestServer(t, material, func(ctx context.Context, transport muxsession.Session) error {
		return restorationCapturePool(ctx, transport, requests)
	})
	forwarder := newTestForwarder(t, material)
	forwarder.relayConnectionLimit = 1
	var rejectedResources []string
	forwarder.observeCapacityRejection = func(resource string) {
		rejectedResources = append(rejectedResources, resource)
	}
	relay, header := restorationPoolTuple(t, server.address(), material.serverName)
	ctx := ingressContext(t)
	if err := restorationPoolExchange(ctx, forwarder, relay, header, "ping"); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := forwarder.session(ctx, relayTarget{relayID: "another"})
	var rejected *tunnel.ProtocolError
	if !errors.As(err, &rejected) || rejected.Code != tunnelv1.CapacityExceeded {
		t.Fatal("new target exceeded full pool", err)
	}
	header.VisitorConnectionID = publicServiceTestID(t, "vc_")
	if err := restorationPoolExchange(ctx, forwarder, relay, header, "ping"); err != nil {
		t.Fatal("exhaustion disrupted an existing pooled session", err)
	}
	if server.accepted.Load() != 1 {
		t.Fatal("existing target opened another transport", server.accepted.Load())
	}
	if len(rejectedResources) != 1 || rejectedResources[0] != "ingress_relay_connections" {
		t.Fatal("pool exhaustion did not identify the resource", rejectedResources)
	}
}
