//go:build js && wasm

package observability

import "net/http"

// portable runtimes do not compose native process exporters.
func observeExportResponse(*http.Response, *exportObservation) {}
