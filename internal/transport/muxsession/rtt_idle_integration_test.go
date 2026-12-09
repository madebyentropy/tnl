package muxsession

import (
	"testing"
	"time"
)

func CheckRTTFirstReadAfterIdle(t *testing.T) {
	for _, transport := range []string{"quic", "wss"} {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			var client, server Session
			if transport == "quic" {
				client, server = newQUICPairLifetime(t, nil, nil, 2*time.Minute)
			} else {
				client, server = newWebSocketPairLifetime(t, 2*time.Minute)
			}
			defer func() {
				if t.Failed() {
					t.Logf("idle transport failure: client=%v server=%v", client.Err(), server.Err())
				}
			}()
			assertRoundTrip(t, client, server, "authentication traffic")
			// deliberately idle beyond the sample lifetime. transport keepalives
			// and its sampler continue, but no visitor requests or RTT reads run.
			time.Sleep(RTTMaxAge + 10*time.Second)
			// ingress and publisher report their outbound session's estimator.
			// an idle QUIC listener only sends ACKs and need not learn a new RTT.
			sample := client.(RTTReporter).RTT()
			if sample.Duration <= 0 || sample.ObservedAt.IsZero() || time.Since(sample.ObservedAt) > RTTMaxAge {
				t.Fatal("first outbound read after idle lacked a fresh measured RTT", sample)
			}
			t.Logf("first outbound read after idle: RTT=%s age=%s", sample.Duration, time.Since(sample.ObservedAt))
			assertRoundTrip(t, client, server, "first visitor after idle")
			for _, session := range []Session{client, server} {
				if err := session.Close(); err != nil {
					t.Fatal(err)
				}
				if got := session.(RTTReporter).RTT(); got != (RTTSample{}) {
					t.Fatal("closed session retained its observation", got)
				}
			}
		})
	}
}
