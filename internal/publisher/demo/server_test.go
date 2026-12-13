package demo

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/browserpage"
)

func TestDemoUsesWhiteOnDarkBranding(t *testing.T) {
	for _, want := range []string{"color-scheme: dark", "--paper: #0d1117", "--ink: #ffffff", "--primary: #86ead4", browserpage.FaviconLink()} {
		if !strings.Contains(string(page), want) {
			t.Errorf("demo page missing %q", want)
		}
	}
}

func TestDemoHeaderAndFont(t *testing.T) {
	html := string(page)
	for _, want := range []string{
		"<header>\n        <h1>tnl demo</h1>",
		`href="https://tnl.dev/docs"`,
		`<span>docs</span>`,
		`width="16"`,
		`height="16"`,
		`viewBox="0 0 24 24"`,
		`aria-hidden="true"`,
		`M11 5H5v2h6V5ZM5 7H3v12h2V7Zm12 12H5v2h12v-2Zm2-6h-2v6h2v-6Zm-8 0H9v2h2v-2Zm2-2h-2v2h2v-2Zm2-2h-2v2h2V9Zm2-2h-2v2h2V7Zm2-2h-2v2h2V5Zm2-2h-2v8h2V3Z`,
		`M21 3h-8v2h8V3Z`,
		"header {\n        display: flex;\n        align-items: center",
		"min-height: 44px",
		`<button id="ping" type="button" disabled aria-busy="true">connecting...</button>`,
		"14px/1.75 ui-monospace",
		"SFMono-Regular",
		"Menlo",
		"Consolas",
		"p code {\n        border: 1px solid var(--rule)",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("demo page missing %q", want)
		}
	}
	for _, unwanted := range []string{"@font-face", "/fonts/", `class="brand"`, "<main>\n        <h1>", "[ ping ]", "[ docs ]", "button:disabled {"} {
		if strings.Contains(html, unwanted) {
			t.Errorf("demo page still contains %q", unwanted)
		}
	}
}

func TestDemoUsesDocsButtonStylesAndASCIIDiagram(t *testing.T) {
	html := strings.Join(strings.Fields(string(page)), " ")
	for _, want := range []string{
		"<dt>response</dt>",
		"border: 1px solid #525252",
		"border-radius: 0",
		"background: #242424",
		"button:enabled:hover",
		"outline: 2px solid var(--primary)",
		"cursor: progress",
		`busy(true, "pinging...")`,
		`ingress (<span id="ingress-region" class="path-label">--</span>)`,
		`to publisher: <span id="to-publisher">unknown</span>`,
		`from publisher: <span id="from-publisher">unknown</span>`,
		`access: <span id="access-path">unknown</span>`,
		`end-to-end RTT: <span id="publisher-rtt">--</span> ms`,
		`publisher (<span id="publisher-label">your computer</span>)`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("demo page missing %q", want)
		}
	}
	for _, unwanted := range []string{"click ping to see", "fallback ready", "browser pong", "↓", `id="feedback-guide"`, "open the feedback toolbar and sign in", "demo activity resets at midnight Pacific time.", "tnl -> local demo", "ping over HTTPS", "from your browser"} {
		if strings.Contains(html, unwanted) {
			t.Errorf("demo page still contains %q", unwanted)
		}
	}
	for _, connector := range []string{
		`<div id="browser-label">your browser</div>`,
		"<pre class=\"path-connector\">\n| ping\nv</pre>",
		"<pre class=\"path-connector\">| <span id=\"browser-ingress\">https · RTT -- ms</span>\nv</pre>",
		`id="to-publisher-hops"`,
		`id="from-publisher-hops"`,
	} {
		if !strings.Contains(string(page), connector) {
			t.Errorf("demo diagram missing aligned connector %q", connector)
		}
	}
	if got := strings.Count(string(page), `<pre class="path-connector">`); got != 2 {
		t.Errorf("demo has %d consistently styled browser connectors, want 2", got)
	}
}

func TestDemoPingUsesLocalStateAndStopsWithServer(t *testing.T) {
	var mu sync.Mutex
	var received []State
	demo, err := Start(func(state State) error {
		mu.Lock()
		received = append(received, state)
		mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if closed {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := demo.Close(ctx); err != nil {
			t.Fatal(err)
		}
	})
	address := strings.TrimPrefix(demo.Target(), "http://")
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("demo listener = %s: %v", demo.Target(), err)
	}
	client := &http.Client{Timeout: time.Second}
	get := func(path string) *http.Response {
		t.Helper()
		response, err := client.Get(demo.Target() + path)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	page := get("/")
	data, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil || page.StatusCode != http.StatusOK ||
		!strings.Contains(string(data), "ingress") || !strings.Contains(string(data), "round trip") ||
		!strings.Contains(string(data), "generated at") ||
		page.Header.Get("Cache-Control") != "no-store" ||
		page.Header.Get("X-Frame-Options") != "DENY" ||
		page.Header.Get("Permissions-Policy") != "camera=(), microphone=(), geolocation=()" ||
		strings.Contains(string(data), "fonts.googleapis.com") ||
		strings.Contains(page.Header.Get("Content-Security-Policy"), "fonts.gstatic.com") ||
		strings.Contains(page.Header.Get("Content-Security-Policy"), "font-src") ||
		!strings.Contains(page.Header.Get("Content-Security-Policy"), "img-src data:") ||
		!strings.Contains(page.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		!strings.Contains(page.Header.Get("Content-Security-Policy"), "form-action 'self'") {
		t.Fatalf("demo page = %d, %v, %q", page.StatusCode, err, data)
	}
	for _, name := range []string{"unused.woff2", "symbols.woff2"} {
		font := get("/fonts/" + name)
		_, err := io.Copy(io.Discard, font.Body)
		font.Body.Close()
		if err != nil || font.StatusCode != http.StatusNotFound {
			t.Fatalf("removed demo font %s = %d, %v", name, font.StatusCode, err)
		}
	}

	response, err := client.Post(demo.Target()+"/ping", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ping before ready = %d", response.StatusCode)
	}
	demo.SetPublicURL("https://actual.generated.tnl.dev")
	demo.SetControlURL("https://control.selected.test")
	demo.SetGuest()
	for count := uint64(1); count <= 2; count++ {
		response, err := client.Post(demo.Target()+"/ping", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		var pong State
		err = json.NewDecoder(response.Body).Decode(&pong)
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK || pong.PublicURL != "https://actual.generated.tnl.dev" ||
			pong.RequestCount != count || response.Close {
			t.Fatalf("pong %d = %+v, status %d, error %v", count, pong, response.StatusCode, err)
		}
		if generated, err := time.Parse(time.RFC3339Nano, pong.GeneratedAt); err != nil ||
			generated.Before(time.Now().Add(-time.Minute)) || generated.After(time.Now().Add(time.Minute)) {
			t.Fatalf("pong generated at = %q, error = %v", pong.GeneratedAt, err)
		}
	}
	mu.Lock()
	if len(received) != 2 || received[0].RequestCount != 1 || received[1].RequestCount != 2 {
		t.Fatalf("terminal callbacks = %+v", received)
	}
	mu.Unlock()
	stateResponse := get("/state")
	var state State
	if err := json.NewDecoder(stateResponse.Body).Decode(&state); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, stateResponse.Body)
	stateResponse.Body.Close()
	if state.PublicURL != "https://actual.generated.tnl.dev" || state.ControlURL != "https://control.selected.test" || state.RequestCount != 2 || state.GeneratedAt == "" || !state.Guest || stateResponse.Close {
		t.Fatalf("state = %+v", state)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := demo.Close(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	if response, err := client.Get(demo.Target() + "/"); err == nil {
		response.Body.Close()
		t.Fatal("demo still accepts connections after stopping")
	}
}
