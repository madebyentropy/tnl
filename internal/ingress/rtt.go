package ingress

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	RTTPath     = "/tnl/v1/ingress"
	RTTProtocol = "tnl-ingress-v1"
)

// RTTConfig describes one infrastructure endpoint, never a service hostname.
type RTTConfig struct {
	Hostname          string
	IngressID         string
	IngressRunID      string
	Region            string
	Connections       int
	SourceConnections int
	Ready             func() bool
	ObserveCapacity   func(resource string)
}

type RTTHandler struct {
	config  RTTConfig
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	sources map[string]int
	active  int
	closed  bool
	workers sync.WaitGroup
}

func NewRTTHandler(ctx context.Context, config RTTConfig) (*RTTHandler, error) {
	if config.Hostname == "" || config.IngressID == "" || config.IngressRunID == "" ||
		config.Connections <= 0 || config.SourceConnections <= 0 || config.Ready == nil {
		return nil, errors.New("ingress RTT requires identity, readiness, and positive connection limits")
	}
	ctx, cancel := context.WithCancel(ctx)
	return &RTTHandler{config: config, ctx: ctx, cancel: cancel, sources: make(map[string]int)}, nil
}

func (h *RTTHandler) Close() error {
	h.mu.Lock()
	h.closed = true
	h.cancel()
	h.mu.Unlock()
	h.workers.Wait()
	return nil
}

func (h *RTTHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != RTTPath || r.URL.RawQuery != "" || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if host != h.config.Hostname || r.TLS == nil || r.TLS.ServerName != h.config.Hostname {
		http.Error(w, "incorrect ingress hostname", http.StatusMisdirectedRequest)
		return
	}
	protocols := strings.Split(strings.Join(r.Header.Values("Sec-WebSocket-Protocol"), ","), ",")
	for i := range protocols {
		protocols[i] = strings.TrimSpace(protocols[i])
	}
	if !slices.Contains(protocols, RTTProtocol) {
		http.Error(w, "ingress RTT protocol is required", http.StatusBadRequest)
		return
	}
	source, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, "source unavailable", http.StatusBadRequest)
		return
	}
	h.mu.Lock()
	if h.closed || !h.config.Ready() {
		h.mu.Unlock()
		http.Error(w, "ingress unavailable", http.StatusServiceUnavailable)
		return
	}
	if h.active >= h.config.Connections || h.sources[source] >= h.config.SourceConnections {
		resource := "ingress_rtt_connections"
		if h.sources[source] >= h.config.SourceConnections {
			resource = "ingress_rtt_source_connections"
		}
		h.mu.Unlock()
		if h.config.ObserveCapacity != nil {
			h.config.ObserveCapacity(resource)
		}
		http.Error(w, "ingress RTT capacity exhausted", http.StatusTooManyRequests)
		return
	}
	h.active++
	h.sources[source]++
	h.workers.Add(1)
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.active--
		h.sources[source]--
		if h.sources[source] == 0 {
			delete(h.sources, source)
		}
		h.mu.Unlock()
		h.workers.Done()
	}()
	ctx, cancel := context.WithTimeout(h.ctx, 10*time.Second)
	defer cancel()
	connection, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: []string{RTTProtocol},
		// this public endpoint carries no cookies, credentials, or service data.
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	defer connection.CloseNow()
	// the close handshake has its own timeout. also bind it to the measurement
	// lifetime so shutdown joins a peer that stops answering after its pongs.
	closed := make(chan struct{})
	stopClose := context.AfterFunc(ctx, func() {
		_ = connection.CloseNow()
		close(closed)
	})
	defer func() {
		if !stopClose() {
			<-closed
		}
	}()
	ctx = connection.CloseRead(ctx)
	samples := make([]float64, 0, 3)
	for range 3 {
		probe, stop := context.WithTimeout(ctx, 2*time.Second)
		started := time.Now()
		err := connection.Ping(probe)
		elapsed := time.Since(started)
		stop()
		if err != nil || !h.config.Ready() {
			return
		}
		samples = append(samples, float64(elapsed)/float64(time.Millisecond))
	}
	slices.Sort(samples)
	var region *string
	if h.config.Region != "" && h.config.Region != "local" {
		region = &h.config.Region
	}
	payload, err := json.Marshal(struct {
		Schema       int       `json:"schema"`
		IngressID    string    `json:"ingress_id"`
		IngressRunID string    `json:"ingress_run_id"`
		Region       *string   `json:"region"`
		RTTMs        float64   `json:"rtt_ms"`
		MeasuredAt   time.Time `json:"measured_at"`
	}{1, h.config.IngressID, h.config.IngressRunID, region, samples[1], time.Now().UTC()})
	if err == nil && connection.Write(ctx, websocket.MessageText, payload) == nil {
		_ = connection.Close(websocket.StatusNormalClosure, "")
	}
}
