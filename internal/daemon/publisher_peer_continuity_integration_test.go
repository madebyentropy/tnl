package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

func exercisePublisherWASMPeerContinuity(ctx context.Context, f *privateSeparatedFixture, runtime *ingressRuntime, visitor *http.Client, origin string, restart func(context.Context, string) error) error {
	id, err := opaqueid.New(opaqueid.IdempotencyPrefix)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/carrier-stream/"+id, nil)
	if err != nil {
		return err
	}
	stream, err := visitor.Do(request)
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
			return errors.New("relay failure replaced or truncated the portable application stream")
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
			return errors.New("portable sibling request failed during carrier repair")
		}
		body, readErr := io.ReadAll(io.LimitReader(reply.Body, 32))
		closeErr := reply.Body.Close()
		if readErr != nil || closeErr != nil || reply.StatusCode != http.StatusOK || string(body) != "same-stream" {
			return errors.New("portable publisher lost its original response controller")
		}
		if err := read(phase + "\n"); err != nil {
			return fmt.Errorf("%s: %w", phase, err)
		}
		return nil
	}
	healthy := func() error {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			snapshot := runtime.forwarder.PeerSnapshot()
			if snapshot.Peers > 0 && snapshot.HealthyCarriers == 2*snapshot.Peers {
				return nil
			}
			select {
			case <-ctx.Done():
				return errors.New("portable peer did not restore both relay carriers")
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
	if err := restart(ctx, ids[0]); err != nil {
		return err
	}
	if err := step("a-lost"); err != nil {
		return err
	}
	if err := healthy(); err != nil {
		return err
	}
	if err := step("a-repaired"); err != nil {
		return err
	}
	if err := restart(ctx, ids[1]); err != nil {
		return err
	}
	if err := step("b-lost"); err != nil {
		return err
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
