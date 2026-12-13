// package demo serves a small local HTTP app for trying a public URL.
package demo

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/madebyentropy/tnl/internal/browserpage"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/publisher/toolbar"
)

//go:embed page.html
var pageTemplate []byte

//go:embed ingress.js
var ingressScript []byte

var measuredPage = bytes.Replace(pageTemplate, []byte("<!-- ingress measurement -->"),
	append(append([]byte("<script>"), ingressScript...), []byte("</script>")...), 1)

var page = func() []byte {
	_, path := toolbar.Script()
	return bytes.Replace(measuredPage, []byte("<!-- favicon -->"), []byte(browserpage.FaviconLink()+`<script type="module" src="`+path+`"></script>`), 1)
}()

var localPage = bytes.Replace(measuredPage, []byte("<!-- favicon -->"), []byte(browserpage.FaviconLink()), 1)

type State struct {
	ControlURL           string                     `json:"control_url,omitempty"`
	NetworkPath          *observability.NetworkPath `json:"network_path,omitempty"`
	PublicURL            string                     `json:"public_url"`
	RequestCount         uint64                     `json:"request_count"`
	GeneratedAt          string                     `json:"generated_at,omitempty"`
	Guest                bool                       `json:"guest,omitempty"`
	Challenge            string                     `json:"challenge,omitempty"`
	PublisherLabel       string                     `json:"publisher_label"`
	PublisherConnections []ConnectionState          `json:"publisher_connections,omitempty"`
	PublisherObservedAt  time.Time                  `json:"publisher_observed_at,omitzero"`
	PublisherValidUntil  time.Time                  `json:"publisher_valid_until,omitzero"`
}

type ConnectionState struct {
	ConnectionSlot int    `json:"connection_slot"`
	State          string `json:"state"`
}

// Options is local display configuration, never a relay placement preference.
type Options struct{ Label string }

func ValidateLabel(value string) error {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > 64 {
		return errors.New("TNL_DEMO_LABEL must be at most 64 plain-text characters")
	}
	for _, c := range value {
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || c == '\u2028' || c == '\u2029' {
			return errors.New("TNL_DEMO_LABEL must be a single line of plain text")
		}
	}
	return nil
}

// New serves inline inside the publisher; it opens no local listener.
func New(options Options) *Server {
	label := options.Label
	if label == "" {
		label = machineLabel(os.Hostname)
	}
	return &Server{inline: true, state: State{PublisherLabel: label}}
}

func machineLabel(hostname func() (string, error)) string {
	name, err := hostname()
	if err != nil || name == "" || ValidateLabel(name) != nil {
		// portable runtimes may not expose a machine hostname.
		return "your computer"
	}
	return name
}

func (d *Server) SetConnections(ready [2]bool, observed, validUntil time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.state.PublisherObservedAt, d.state.PublisherValidUntil = observed, validUntil
	d.state.PublisherConnections = make([]ConnectionState, 2)
	for slot, ready := range ready {
		state := "unavailable"
		if ready {
			state = "ready"
		}
		d.state.PublisherConnections[slot] = ConnectionState{slot, state}
	}
}

type Server struct {
	inline   bool
	listener net.Listener
	server   *http.Server
	done     chan error
	mu       sync.Mutex
	state    State
	onPing   func(State) error
}

// Start binds the demo only to loopback and returns a ready local HTTP server.
func Start(onPing func(State) error) (*Server, error) {
	label := os.Getenv("TNL_DEMO_LABEL")
	if err := ValidateLabel(label); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen for local demo: %w", err)
	}
	demo := New(Options{Label: label})
	demo.inline = false
	demo.listener, demo.done, demo.onPing = listener, make(chan error, 1), onPing
	demo.server = &http.Server{Handler: demo, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10}
	go func() { demo.done <- demo.server.Serve(listener) }()
	return demo, nil
}

func (d *Server) Target() string { return "http://" + d.listener.Addr().String() }

// SetPublicURL uses the hostname confirmed by the publisher when it becomes ready.
func (d *Server) SetPublicURL(value string) {
	d.mu.Lock()
	d.state.PublicURL = value
	d.mu.Unlock()
}

// SetControlURL supplies the selected control origin, not a derived hostname.
func (d *Server) SetControlURL(value string) {
	d.mu.Lock()
	d.state.ControlURL = value
	d.mu.Unlock()
}

func (d *Server) SetGuest() {
	d.mu.Lock()
	d.state.Guest = true
	d.mu.Unlock()
}

func (d *Server) ResetActivity() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.state.RequestCount, d.state.GeneratedAt = 0, ""
}

func (d *Server) Close(ctx context.Context) error {
	err := d.server.Shutdown(ctx)
	select {
	case serveErr := <-d.done:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			err = errors.Join(err, serveErr)
		}
	case <-ctx.Done():
		err = errors.Join(err, ctx.Err())
	}
	return err
}

func (d *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self' 'unsafe-inline'; connect-src 'self' https: wss:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	switch {
	case r.URL.Path == "/" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if d.inline {
			_, _ = w.Write(page)
		} else {
			_, _ = w.Write(localPage)
		}
	case r.URL.Path == "/state" && r.Method == http.MethodGet:
		d.mu.Lock()
		state := d.state
		d.mu.Unlock()
		writeState(w, requestState(state, r))
	case r.URL.Path == "/ping" && r.Method == http.MethodPost:
		if r.ContentLength != 0 {
			http.Error(w, "ping takes no body", http.StatusBadRequest)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		challenge := query.Get("challenge")
		if err != nil || len(query["challenge"]) > 1 || len(query["challenge"]) == 1 && !validChallenge(challenge) {
			http.Error(w, "challenge must contain 1-128 URI-safe characters", http.StatusBadRequest)
			return
		}
		d.mu.Lock()
		if d.state.PublicURL == "" {
			d.mu.Unlock()
			http.Error(w, "public URL is not ready", http.StatusServiceUnavailable)
			return
		}
		d.state.RequestCount++
		state := d.state
		if d.onPing != nil {
			if err := d.onPing(state); err != nil {
				d.mu.Unlock()
				http.Error(w, "could not print ping in terminal", http.StatusInternalServerError)
				return
			}
		}
		d.state.GeneratedAt = time.Now().UTC().Format(time.RFC3339Nano)
		state.GeneratedAt = d.state.GeneratedAt
		d.mu.Unlock()
		state.Challenge = challenge
		writeState(w, requestState(state, r))
	default:
		http.NotFound(w, r)
	}
}

func validChallenge(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~') {
			return false
		}
	}
	return true
}

func requestState(state State, r *http.Request) State {
	state.NetworkPath = requestNetworkPath(r.Header)
	if !state.PublisherValidUntil.After(time.Now()) && len(state.PublisherConnections) != 0 {
		state.PublisherConnections = []ConnectionState{{0, "unknown"}, {1, "unknown"}}
	}
	return state
}

func writeState(w http.ResponseWriter, state State) {
	// ingress RTT arrives with the visitor connection and expires at the
	// publisher. reuse fresh observations; retire unavailable ones so the next
	// request can receive a new sample without reconnecting on every ping.
	if path := state.NetworkPath; path != nil && path.ToPublisher.Delivery == "relay" && path.ToPublisher.IngressRelayTransport != "" && path.ToPublisher.IngressRelayRTTMillis == 0 {
		w.Header().Set("Connection", "close")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(state)
}
