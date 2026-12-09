package observability

import "github.com/madebyentropy/tnl/internal/naming/opaqueid"

// ForwardingDiagnosticSample selects the same bounded healthy-control sample at
// ingress, relay and publisher. failure counters remain unsampled. log budgets
// still report suppression; a correlation ID alone does not promise a trace.
func ForwardingDiagnosticSample(visitor string) bool {
	if !opaqueid.Valid(visitor, opaqueid.VisitorConnectionPrefix) {
		return false
	}
	hash := uint32(2166136261)
	for _, character := range visitor {
		hash = (hash ^ uint32(character)) * 16777619
	}
	return hash&255 == 0
}
