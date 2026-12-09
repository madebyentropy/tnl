package tnl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/madebyentropy/tnl/internal/naming"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/ingressv1"
)

var ErrIngressUnavailable = errors.New("no ingress could be measured")
var ErrIngressCleanup = errors.New("ingress measurement cleanup failed")

type IngressOptions struct {
	ControlURL string
	// HTTPClient supplies transport trust; redirects and ambient cookies are disabled.
	HTTPClient *http.Client
}

type IngressMeasurement struct {
	URL          string
	Region       *string
	RTTMs        float64
	IngressID    string
	IngressRunID string
	MeasuredAt   time.Time
}

// Ingress measures advertised infrastructure origins and closes its probes.
// this opt-in experimental operation does not change service traffic or placement.
func Ingress(ctx context.Context, options IngressOptions) (IngressMeasurement, error) {
	origin := options.ControlURL
	if origin == "" {
		origin = "https://control.tnl.dev"
	}
	if _, err := naming.ParseInfrastructureOrigin(origin); err != nil {
		return IngressMeasurement{}, err
	}
	client := *http.DefaultClient
	if options.HTTPClient != nil {
		client = *options.HTTPClient
	}
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	origins, err := discoverIngress(work, &client, origin)
	if err != nil {
		return IngressMeasurement{}, errors.Join(context.Cause(ctx), err)
	}
	until, _ := work.Deadline()
	batches := time.Duration(max(1, (len(origins)+3)/4))
	budget := max(time.Millisecond, (time.Until(until)-2*time.Second*(batches-1))/batches)
	var mu sync.Mutex
	var results []IngressMeasurement
	var failures []error
	next := 0
	var workers sync.WaitGroup
	for range min(4, len(origins)) {
		workers.Go(func() {
			for {
				mu.Lock()
				if next == len(origins) || work.Err() != nil {
					mu.Unlock()
					return
				}
				url := origins[next]
				next++
				mu.Unlock()
				candidate, stop := context.WithTimeout(work, budget)
				result, err := probeIngress(candidate, &client, url)
				stop()
				mu.Lock()
				if err == nil {
					results = append(results, result)
				}
				if errors.Is(err, ErrIngressCleanup) {
					failures = append(failures, err)
					cancel()
				}
				mu.Unlock()
			}
		})
	}
	workers.Wait()
	if err := errors.Join(append(failures, context.Cause(ctx))...); err != nil {
		return IngressMeasurement{}, err
	}
	slices.SortFunc(results, func(a, b IngressMeasurement) int {
		if a.RTTMs < b.RTTMs {
			return -1
		}
		if a.RTTMs > b.RTTMs {
			return 1
		}
		return strings.Compare(a.URL, b.URL)
	})
	if len(results) == 0 {
		return IngressMeasurement{}, ErrIngressUnavailable
	}
	return results[0], nil
}

func discoverIngress(ctx context.Context, client *http.Client, origin string) (_ []string, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/discovery", nil)
	if err != nil {
		return nil, ErrIngressUnavailable
	}
	request.Header.Set("Cache-Control", "no-store")
	response, err := client.Do(request)
	if err != nil {
		return nil, ErrIngressUnavailable
	}
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil {
			err = errors.Join(err, ErrIngressCleanup)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, ErrIngressUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	if err != nil || len(data) > 64<<10 {
		return nil, ErrIngressUnavailable
	}
	var facts struct {
		Entrypoints []json.RawMessage `json:"ingress_entrypoints"`
	}
	if json.Unmarshal(data, &facts) != nil || len(facts.Entrypoints) > 16 {
		return nil, ErrIngressUnavailable
	}
	origins := make([]string, 0, len(facts.Entrypoints))
	for _, raw := range facts.Entrypoints {
		var entry controlv1.InfrastructureEntrypoint
		if !ingressObject(raw, &entry, "url", "region") || !ingressv1.ValidRegion(entry.Region) {
			return nil, ErrIngressUnavailable
		}
		if _, err := naming.ParseInfrastructureOrigin(entry.Url); err != nil {
			return nil, ErrIngressUnavailable
		}
		if !slices.Contains(origins, entry.Url) {
			origins = append(origins, entry.Url)
		}
	}
	return origins, nil
}

func ingressObject(data []byte, target any, keys ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil
}

func probeIngress(ctx context.Context, client *http.Client, origin string) (result IngressMeasurement, err error) {
	connection, _, err := websocket.Dial(ctx, origin+ingressv1.Path, &websocket.DialOptions{
		HTTPClient: client, Subprotocols: []string{ingressv1.Subprotocol}, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return result, ErrIngressUnavailable
	}
	defer func() {
		// the exchange is complete. close the physical connection directly;
		// a peer that stops reading must not extend the measurement deadline.
		if closeErr := connection.CloseNow(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			err = errors.Join(err, ErrIngressCleanup)
		}
	}()
	if connection.Subprotocol() != ingressv1.Subprotocol {
		return result, ErrIngressUnavailable
	}
	connection.SetReadLimit(ingressv1.MaxResultBytes)
	kind, data, err := connection.Read(ctx)
	if err != nil || kind != websocket.MessageText {
		return result, ErrIngressUnavailable
	}
	var measured ingressv1.Measurement
	if !ingressObject(data, &measured, "schema", "ingress_id", "ingress_run_id", "region", "rtt_ms", "measured_at") ||
		!measured.Valid(time.Now()) {
		return result, ErrIngressUnavailable
	}
	return IngressMeasurement{URL: origin, Region: measured.Region, RTTMs: measured.RTTMs,
		IngressID: measured.IngressID, IngressRunID: measured.IngressRunID, MeasuredAt: measured.MeasuredAt}, nil
}
