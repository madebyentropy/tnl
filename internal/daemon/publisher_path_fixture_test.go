package daemon

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

// raw application headers are evidence, rather than a per-SDK renamed subset.
// missing measurements may warm up; malformed or spoofed facts fail immediately.
func missingPublisherPathEvidence(headers map[string]string, access, traceparent, publisherTransport string) ([]string, error) {
	if headers["tnl-access-path"] != access || headers["traceparent"] != traceparent ||
		!opaqueid.Valid(headers["tnl-visitor-connection-id"], opaqueid.VisitorConnectionPrefix) ||
		!opaqueid.Valid(headers["tnl-service-run-id"], opaqueid.ServiceRunPrefix) {
		return nil, fmt.Errorf("application lost trusted %s request correlation", access)
	}
	for name, value := range headers {
		if strings.HasPrefix(name, "tnl-") && (value == "forged" || value == "visitor-supplied") {
			return nil, fmt.Errorf("application retained spoofed %s", name)
		}
	}
	for _, name := range []string{"tnl-publisher-transport", "tnl-ingress-relay-transport"} {
		if headers[name] != "" {
			return nil, fmt.Errorf("application retained retired header %s", name)
		}
	}
	if access == "public" {
		if headers["tnl-ingress-id"] == "" || !opaqueid.Valid(headers["tnl-ingress-run-id"], opaqueid.IngressRunPrefix) {
			return nil, fmt.Errorf("public application lost ingress process identity")
		}
	} else {
		for _, name := range []string{"tnl-ingress-id", "tnl-ingress-run-id", "tnl-ingress-region"} {
			if headers[name] != "" {
				return nil, fmt.Errorf("connector application retained public fact %s", name)
			}
		}
	}
	var missing []string
	require := func(name string, valid func(string) bool) error {
		value := headers[name]
		if value == "" {
			missing = append(missing, name)
		} else if !valid(value) {
			return fmt.Errorf("application reported invalid %s=%q", name, value)
		}
		return nil
	}
	now := time.Now()
	fresh := func(value string) bool {
		at, err := time.Parse(time.RFC3339Nano, value)
		return err == nil && !at.After(now) && now.Sub(at) <= time.Minute
	}
	positive := func(value string) bool {
		n, err := strconv.ParseFloat(value, 64)
		return err == nil && n > 0 && !math.IsInf(n, 0) && !math.IsNaN(n)
	}
	transport := func(value string) bool { return value == "quic" || value == "wss" }
	for _, field := range []struct {
		name  string
		valid func(string) bool
	}{{"tnl-publisher-rtt-ms", positive}, {"tnl-publisher-rtt-observed-at", fresh}} {
		if err := require(field.name, field.valid); err != nil {
			return nil, err
		}
	}
	for _, prefix := range []string{"tnl-to-publisher-", "tnl-from-publisher-"} {
		if err := require(prefix+"delivery", func(value string) bool {
			return value == "relay" || value == "direct" && publisherTransport == ""
		}); err != nil {
			return nil, err
		}
		if err := require(prefix+"delivery-observed-at", fresh); err != nil {
			return nil, err
		}
		first, absent := "ingress", "connector"
		if access == "connector" {
			first, absent = absent, first
		}
		for _, suffix := range []string{"transport", "rtt-ms", "rtt-observed-at"} {
			if headers[prefix+absent+"-relay-"+suffix] != "" {
				return nil, fmt.Errorf("%s application retained %s relay evidence", access, absent)
			}
		}
		if headers[prefix+"delivery"] != "relay" {
			continue
		}
		for _, field := range []struct {
			name  string
			valid func(string) bool
		}{
			{"relay-service-id", func(value string) bool { return value != "" }},
			{"relay-id", func(value string) bool { return value != "" }},
			{"relay-run-id", func(value string) bool { return opaqueid.Valid(value, opaqueid.RelayRunPrefix) }},
			{"publisher-connection-id", func(value string) bool { return opaqueid.Valid(value, opaqueid.PublisherConnectionPrefix) }},
			{"publisher-connection-slot", func(value string) bool { return value == "0" || value == "1" }},
			{"publisher-connection-assignment-revision", func(value string) bool { n, err := strconv.ParseUint(value, 10, 64); return err == nil && n > 0 }},
		} {
			if err := require(prefix+field.name, field.valid); err != nil {
				return nil, err
			}
		}
		for _, hop := range []string{first + "-relay", "relay-publisher"} {
			if err := require(prefix+hop+"-transport", func(value string) bool {
				return transport(value) && (hop != "relay-publisher" || publisherTransport == "" || value == publisherTransport)
			}); err != nil {
				return nil, err
			}
			if err := require(prefix+hop+"-rtt-ms", positive); err != nil {
				return nil, err
			}
			if err := require(prefix+hop+"-rtt-observed-at", fresh); err != nil {
				return nil, err
			}
		}
	}
	return missing, nil
}
