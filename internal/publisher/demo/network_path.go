package demo

import (
	"net/http"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/httpstream"
)

// the publisher replaces these individual headers before application dispatch.
// the demo consumes them like any other HTTP application, including on loopback.
func requestNetworkPath(h http.Header) *observability.NetworkPath {
	return httpstream.DecodeNetworkPathHeaders(h, time.Now())
}
