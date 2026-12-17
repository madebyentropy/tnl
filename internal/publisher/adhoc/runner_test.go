package adhoc

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/client/authority"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/applicationlimits"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/publisher/identity/publishingtest"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func namespacePublisher(t *testing.T, f *publishingtest.Fixture, state *clientstate.Store) *publisheridentity.Native {
	t.Helper()
	owner, err := f.Owner()
	if err != nil {
		t.Fatal(err)
	}
	a, err := authority.New(f.URL, f.HTTP, "")
	if err != nil {
		t.Fatal(err)
	}
	native, _, err := publisheridentity.EnsureNamespace(t.Context(), state, owner, a, "tm_0000000000000000000001", f.DomainID, f.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	return native
}

func TestRunCleansExactAllocationAfterCanceledCallback(t *testing.T) {
	if !testutil.IsolatedPublishingTest(t) {
		return
	}
	f := publishingtest.New(t, testutil.PublishingHooks{})
	d, err := clientstate.OpenWithOptions(t.Context(), filepath.Join(t.TempDir(), "state"), clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	state, err := d.Server(t.Context(), f.URL)
	if err != nil {
		t.Fatal(err)
	}
	invocation, _ := opaqueid.New(opaqueid.InvocationPrefix)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	registrationErr := errors.New("registration is no longer current")
	allocated := ""
	err = Run(ctx, Options{ControlURL: f.URL, State: state, Publisher: namespacePublisher(t, f, state), InvocationID: invocation, Target: "http://app.internal:3000", Limits: applicationlimits.Limits{Requests: 1}, OnAllocated: func(service controlv1.Service) error { allocated = service.Id; cancel(); return registrationErr }})
	deleted := f.DeletedIDs()
	if !errors.Is(err, registrationErr) || f.Allocations.Load() != 1 || f.Deletions.Load() != 1 || len(deleted) != 1 || deleted[0] != allocated || f.Runs.Load() != 0 {
		t.Fatalf("allocation cleanup lost exact ownership: err=%v allocations=%d deleted=%v allocated=%s", err, f.Allocations.Load(), deleted, allocated)
	}
}

func TestRunRejectsLimitsAndMissingScopeBeforeAllocation(t *testing.T) {
	invocation, _ := opaqueid.New(opaqueid.InvocationPrefix)
	options := Options{ControlURL: "https://control.example", State: &clientstate.Store{}, InvocationID: invocation, Target: "http://127.0.0.1:3000", Limits: applicationlimits.Limits{RateRequests: 1, RatePer: -time.Second}}
	if err := Run(t.Context(), options); err == nil {
		t.Fatal("invalid rate reached allocation")
	}
	options.Limits = applicationlimits.Limits{}
	if err := Run(t.Context(), options); !errors.Is(err, publisheridentity.ErrScope) {
		t.Fatalf("missing scope accepted: %v", err)
	}
}
