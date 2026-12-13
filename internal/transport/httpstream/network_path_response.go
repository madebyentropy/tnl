package httpstream

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/madebyentropy/tnl/internal/buildinfo"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type pathResponseKey struct{}

type pathResponseState struct {
	headers       http.Header
	visitorFields int
	details       bool
}

type pathResponseWriter struct {
	http.ResponseWriter
	state           *pathResponseState
	wrote, hijacked bool
}

func newPathResponse(w http.ResponseWriter, r *http.Request, path observability.NetworkPath, hasPath bool) (*pathResponseWriter, *http.Request) {
	fields := make(http.Header)
	if hasPath {
		fields = EncodeNetworkPathHeaders(path, time.Now())
	}
	fields.Set("Tnl-Publisher-Version", buildinfo.Version)
	fields.Set("Tnl-Publisher-Commit", buildinfo.Commit)
	parent := observability.WireTrace(r.Context()).TraceParent
	if parent == "" {
		parent = path.TraceParent
	}
	if parent == "" || (tunnelv1.TraceContext{TraceParent: parent}).Validate() != nil {
		parent = ""
	}
	fields.Set("Tnl-Traceparent", parent)
	state := &pathResponseState{headers: make(http.Header)}
	for name, values := range fields {
		value := values[0]
		if safePathHeader(value) {
			state.headers.Set(name, value)
		}
	}
	return &pathResponseWriter{ResponseWriter: w, state: state},
		r.WithContext(context.WithValue(r.Context(), pathResponseKey{}, state))
}

// AllowResponsePathDetails is called only after current visitor authorization
// succeeds. cookies, request headers, and anonymous permission cannot enable it.
func AllowResponsePathDetails(r *http.Request) {
	if state, ok := r.Context().Value(pathResponseKey{}).(*pathResponseState); ok {
		state.details = true
	}
}

func (s *pathResponseState) apply(header http.Header) {
	cleanResponsePathHeaders(header)
	if !s.details {
		if parent := s.headers.Get("Tnl-Traceparent"); parent != "" {
			header.Set("Tnl-Traceparent", parent)
		}
		return
	}
	for name, values := range s.headers {
		header.Set(name, values[0])
	}
}

func cleanResponsePathHeaders(header http.Header) {
	stripPathHeaders(header)
	for name, values := range header {
		field := name
		trailer := strings.HasPrefix(strings.ToLower(name), strings.ToLower(http.TrailerPrefix))
		if trailer {
			field = name[len(http.TrailerPrefix):]
		}
		switch {
		case trailer && reservedPathHeaders[strings.ToLower(field)]:
			delete(header, name)
		case strings.EqualFold(name, "Trailer"):
			var kept []string
			for _, value := range values {
				for _, token := range strings.Split(value, ",") {
					token = strings.TrimSpace(token)
					if token != "" && !reservedPathHeaders[strings.ToLower(token)] {
						kept = append(kept, token)
					}
				}
			}
			delete(header, name)
			if len(kept) != 0 {
				header[name] = []string{strings.Join(kept, ", ")}
			}
		}
	}
}

func (w *pathResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *pathResponseWriter) WriteHeader(status int) {
	if !w.wrote {
		w.state.apply(w.Header())
	}
	if status >= 200 || status == http.StatusSwitchingProtocols {
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *pathResponseWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *pathResponseWriter) Flush() { _ = w.FlushError() }

func (w *pathResponseWriter) FlushError() error {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *pathResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.hijacked = true
	}
	return conn, rw, err
}

func (w *pathResponseWriter) cleanTrailers() {
	if w.wrote {
		cleanResponsePathHeaders(w.Header())
	}
}
