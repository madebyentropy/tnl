// package ingressv1 defines the public infrastructure RTT exchange.
// ingress sends three WebSocket control pings, then one median result.
package ingressv1

import (
	"math"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	Path           = "/tnl/v1/ingress"
	Subprotocol    = "tnl-ingress-v1"
	MaxResultBytes = 4096
)

var runID = regexp.MustCompile(`^ir_[A-Za-z0-9]{22}$`)
var regionID = regexp.MustCompile(`^(local|[a-z][a-z0-9-]*:[a-z0-9][a-z0-9-]*)$`)

type Measurement struct {
	Schema       int       `json:"schema"`
	IngressID    string    `json:"ingress_id"`
	IngressRunID string    `json:"ingress_run_id"`
	Region       *string   `json:"region"`
	RTTMs        float64   `json:"rtt_ms"`
	MeasuredAt   time.Time `json:"measured_at"`
}

func ValidRegion(value *string) bool {
	return value == nil || len(*value) <= 63 && regionID.MatchString(*value)
}

func (m Measurement) Valid(now time.Time) bool {
	return m.Schema == 1 && m.IngressID != "" && len([]rune(m.IngressID)) <= 256 &&
		strings.IndexFunc(m.IngressID, unicode.IsSpace) < 0 && runID.MatchString(m.IngressRunID) &&
		ValidRegion(m.Region) && m.RTTMs > 0 && m.RTTMs <= 2000 && !math.IsNaN(m.RTTMs) &&
		!m.MeasuredAt.After(now.Add(5*time.Second)) && !m.MeasuredAt.Before(now.Add(-time.Minute))
}
