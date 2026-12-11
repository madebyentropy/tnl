package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

func exercisePublisherWASMPeerContinuity(ctx context.Context, f *privateSeparatedFixture, runtime *ingressRuntime, visitor *http.Client, origin string, restart func(context.Context, string) error) error {
	// successive portable runtimes share one ingress. a retired publication may
	// still own cleanup capacity; qualify only the exact current publication.
	var runID string
	err := f.inspect.QueryRowContext(ctx, `
		SELECT CASE WHEN count(*)=1 THEN min(run.id) ELSE '' END
		FROM control.service_endpoints endpoint
		JOIN control.service_runs run ON run.service_id=endpoint.service_id AND run.closed_at IS NULL
			AND (endpoint.service_run_id IS NULL OR endpoint.service_run_id=run.id)
		WHERE endpoint.hostname=$1 AND endpoint.retired_at IS NULL
	`, strings.TrimPrefix(origin, "https://")).Scan(&runID)
	if err != nil {
		return fmt.Errorf("read portable continuity service run: %w", err)
	}
	if !opaqueid.Valid(runID, opaqueid.ServiceRunPrefix) {
		return errors.New("portable continuity requires one current service run")
	}
	id, err := opaqueid.New(opaqueid.IdempotencyPrefix)
	if err != nil {
		return err
	}
	// the retained response spans all failure cycles. individual sibling
	// requests keep the fixture client's timeout; the response uses ctx.
	streamClient := *visitor
	streamClient.Timeout = 0
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/carrier-stream/"+id, nil)
	if err != nil {
		return err
	}
	stream, err := streamClient.Do(request)
	if err != nil {
		return errors.New("open portable continuity stream")
	}
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusOK || stream.TLS == nil || len(stream.TLS.VerifiedChains) == 0 {
		return errors.New("portable continuity did not use verified visitor TLS")
	}
	read := func(want string) error {
		got := make([]byte, len(want))
		if _, err := io.ReadFull(stream.Body, got); err != nil || string(got) != want {
			return fmt.Errorf("relay failure replaced or truncated the portable application stream: got %q want %q: %w", got, want, err)
		}
		return nil
	}
	if err := read("open\n"); err != nil {
		return err
	}
	step := func(phase string) error {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/carrier-step/"+id+"/"+phase, nil)
		if err != nil {
			return err
		}
		reply, err := visitor.Do(request)
		if err != nil {
			return fmt.Errorf("%s: portable sibling request failed during carrier repair: %w", phase, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(reply.Body, 32))
		closeErr := reply.Body.Close()
		if readErr != nil || closeErr != nil || reply.StatusCode != http.StatusOK || string(body) != "same-stream" {
			return fmt.Errorf("%s: portable publisher lost its original response controller: status=%d body=%q: %w", phase, reply.StatusCode, body, errors.Join(readErr, closeErr))
		}
		if err := read(phase + "\n"); err != nil {
			return fmt.Errorf("%s: %w", phase, err)
		}
		return nil
	}
	healthy := func() error {
		recovery, stop := context.WithTimeout(ctx, 20*time.Second)
		defer stop()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			snapshot := runtime.forwarder.ServiceRunPeerSnapshot(runID)
			if snapshot.Peers == 1 && snapshot.HealthyCarriers == 2 {
				return nil
			}
			select {
			case <-recovery.Done():
				return fmt.Errorf("portable peer did not restore both relay carriers: %+v; %s: %w", snapshot,
					publisherWASMPeerRepairState(ctx, f, origin), context.Cause(recovery))
			case <-ticker.C:
			}
		}
	}
	if err := healthy(); err != nil {
		return err
	}
	// the fixture owns exactly two relay processes. snapshot their identities
	// before handing either restart to the test's main goroutine.
	ids := make([]string, 0, len(f.relayProcesses))
	for id := range f.relayProcesses {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(ids) != 2 {
		return errors.New("portable continuity fixture requires two relays")
	}
	for cycle := range 2 {
		for slot, id := range ids {
			if err := restart(ctx, id); err != nil {
				return err
			}
			if err := step(fmt.Sprintf("cycle-%d-slot-%d-lost", cycle, slot)); err != nil {
				return err
			}
			if err := healthy(); err != nil {
				return fmt.Errorf("cycle %d slot %d repair: %w", cycle, slot, err)
			}
			if err := step(fmt.Sprintf("cycle-%d-slot-%d-repaired", cycle, slot)); err != nil {
				return err
			}
		}
	}
	if err := step("end"); err != nil {
		return err
	}
	tail, err := io.ReadAll(io.LimitReader(stream.Body, 32))
	if err != nil || len(tail) != 0 {
		return errors.New("portable continuity lost final response completion")
	}
	return nil
}

func publisherWASMPeerRepairState(parent context.Context, f *privateSeparatedFixture, origin string) string {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	var state string
	err := f.inspect.QueryRowContext(ctx, `
		SELECT COALESCE(jsonb_agg(jsonb_build_object(
			'run',run.id,'run_state',run.state,'run_live',run.serving_until>now(),
			'slot',slot.connection_slot,'assignment',slot.connection_assignment_revision,
			'connection',slot.publisher_connection_id,'state',slot.state,'session_open',slot.session_open,
			'relay',slot.relay_service_id,'claim_run',slot.relay_run_id,
			'current_run',lease.relay_run_id,'lease_live',lease.lease_expires_at>now(),
			'serving',lease.serving_until>now(),'draining',lease.draining
		) ORDER BY slot.connection_slot)::text,'[]')
		FROM control.service_endpoints endpoint
		JOIN control.service_runs run ON run.service_id=endpoint.service_id AND run.closed_at IS NULL
		JOIN control.service_connection_slots slot ON slot.service_run_id=run.id
		LEFT JOIN control.relay_leases lease ON lease.relay_service_id=slot.relay_service_id
		WHERE endpoint.hostname=$1 AND endpoint.retired_at IS NULL
	`, strings.TrimPrefix(origin, "https://")).Scan(&state)
	if err != nil {
		return fmt.Sprintf("read repair state: %v", err)
	}
	return "control repair state=" + state
}
