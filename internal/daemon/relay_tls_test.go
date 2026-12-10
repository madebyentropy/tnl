package daemon

import (
	"testing"

	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
)

func TestPublicRelayTLSExceptionReachesBothServingRoles(t *testing.T) {
	for _, allow := range []bool{false, true} {
		config := daemonconfig.Config{AllowClassicalRelayTLS: allow, PublisherConnectionStreamLimit: 32}
		if relay := relayProcessSettingsFrom(config); relay.allowClassicalTLS != allow {
			t.Fatal("split relay lost its public WSS policy", allow)
		}
		if standalone := standaloneSettingsFrom(config); standalone.allowClassicalRelayTLS != allow {
			t.Fatal("standalone lost its public WSS policy", allow)
		}
	}
}
