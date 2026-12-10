package stream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
)

// accept client writes after its ClientHello without delivering them. this models
// a queued/lost client Finished, not a TLS protocol refusal or application error.
type pendingTLSClientConn struct {
	net.Conn
	first atomic.Bool
	held  atomic.Int64
}

func (c *pendingTLSClientConn) Write(p []byte) (int, error) {
	if c.first.CompareAndSwap(false, true) {
		return c.Conn.Write(p)
	}
	c.held.Add(int64(len(p)))
	return len(p), nil
}

func TestVisitorTLSClientReadyDoesNotPromotePendingServerHandshake(t *testing.T) {
	for _, stop := range []string{"publisher cancellation", "upstream EOF"} {
		t.Run(stop, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const hostname = "service.example.test"
				certificate := visitorfixture.Certificate(t, hostname)
				incoming, outgoing := net.Pipe()
				defer incoming.Close()
				defer outgoing.Close()
				if err := outgoing.SetDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var tlsCompleted, entered atomic.Bool
				endpoint := Stream{
					Protocol: config.ProtocolHTTP, Hostname: hostname, Target: "127.0.0.1:1",
					TLS: &tls.Config{Certificates: []tls.Certificate{certificate}},
					ObserveHTTPSetup: func(complete bool) {
						if complete {
							tlsCompleted.Store(true)
						}
					},
					Visitor: HTTPVisitor{Frontend: visitorFrontendFunc(func(context.Context, *tls.Conn, HTTPTarget) error {
						entered.Store(true)
						return errors.New("pending visitor entered the HTTP frontend")
					})},
				}
				done := make(chan error, 1)
				go func() { done <- endpoint.Forward(ctx, incoming) }()
				gate := &pendingTLSClientConn{Conn: outgoing}
				client := tls.Client(gate, &tls.Config{
					RootCAs: visitorfixture.Roots(t, certificate), ServerName: hostname,
					MinVersion: tls.VersionTLS13,
				})
				if err := client.HandshakeContext(t.Context()); err != nil {
					t.Fatal("client did not complete its side of TLS", err)
				}
				if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: "+hostname+"\r\n\r\n"); err != nil {
					t.Fatal("client did not accept an HTTP write", err)
				}
				if gate.held.Load() == 0 || tlsCompleted.Load() || entered.Load() {
					t.Fatal("client readiness was incorrectly treated as server admission")
				}
				if stop == "publisher cancellation" {
					cancel()
				} else {
					_ = outgoing.Close()
				}
				err := <-done
				if stop == "publisher cancellation" && !errors.Is(err, context.Canceled) {
					t.Fatal("pending TLS lost the publisher stop cause", err)
				}
				if stop == "upstream EOF" && (!errors.Is(err, io.EOF) || errors.Is(err, context.Canceled)) {
					t.Fatal("upstream EOF was misattributed to publisher cancellation", err)
				}
				if tlsCompleted.Load() || entered.Load() {
					t.Fatal("unfinished server TLS entered the HTTP frontend")
				}
			})
		})
	}
}
