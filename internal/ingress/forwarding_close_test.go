package ingress

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

type closingRelayConnector struct{ started, stopping, release chan struct{} }

func TestForwarderCloseKeepsPoolUntilPeerLifetimeEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newForwarder(nil)
		life, cancel := context.WithCancel(f.context)
		p := &ingressPeer{ctx: life, cancel: cancel, done: make(chan struct{})}
		f.sharedPeers = map[servicePeerKey]*ingressPeer{{}: p}
		closed := make(chan error, 1)
		go func() { closed <- f.Close() }()
		<-life.Done()
		synctest.Wait()
		if f.context.Err() != nil || len(closed) != 0 {
			t.Error("pool closed before the peer could send its FIN")
		}
		close(p.done)
		if err := <-closed; err != nil || f.context.Err() == nil {
			t.Fatal("pool did not close after the peer joined", err)
		}
	})
}

func (c *closingRelayConnector) Credential() string { return forwardingClusterSecret }
func (c *closingRelayConnector) Connect(ctx context.Context, _ relayTarget) (muxsession.Session, error) {
	close(c.started)
	<-ctx.Done()
	close(c.stopping)
	<-c.release
	return nil, context.Cause(ctx)
}

func TestForwarderCloseJoinsCanceledSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connector := &closingRelayConnector{make(chan struct{}), make(chan struct{}), make(chan struct{})}
		forwarder := newForwarder(connector)
		requestDone := make(chan struct{})
		go func() {
			defer close(requestDone)
			_, _, _, _ = forwarder.session(t.Context(), relayTarget{relayID: "relay_1"})
		}()
		<-connector.started
		closed := make(chan struct{})
		go func() { defer close(closed); _ = forwarder.Close() }()
		<-connector.stopping
		synctest.Wait()
		select {
		case <-closed:
			t.Error("Close returned before connection setup joined")
		default:
		}
		close(connector.release)
		<-closed
		<-requestDone
	})
}
