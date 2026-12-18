package deployment

import (
	"context"
	"errors"
	"testing"

	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type serverDiscoveryFunc func(context.Context) (controlv1.ControlDiscovery, error)

func (f serverDiscoveryFunc) Discovery(ctx context.Context) (controlv1.ControlDiscovery, error) {
	return f(ctx)
}

func TestPublicHTTPAssignmentRequiresServerDiscovery(t *testing.T) {
	failure := errors.New("discovery unavailable")
	var p assignmentPublisher
	a := controlv1.DeploymentPublisherServiceAssignment{
		TrustRevision: 1,
		Configuration: controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP), Target: "http://127.0.0.1:3000", Public: new(true)},
	}
	if err := p.publish(t.Context(), a, service.RunConfig{}, nil); !errors.Is(err, ErrAssignment) {
		t.Fatal("public HTTP assignment accepted missing discovery", err)
	}
	p.ServerDiscovery = serverDiscoveryFunc(func(ctx context.Context) (controlv1.ControlDiscovery, error) {
		if ctx != t.Context() {
			t.Fatal("server discovery lost its operation context")
		}
		return controlv1.ControlDiscovery{}, failure
	})
	if err := p.publish(t.Context(), a, service.RunConfig{}, nil); !errors.Is(err, failure) {
		t.Fatal("public HTTP assignment hid discovery failure", err)
	}
}

func TestAssignmentBrowserDiscoveryDoesNotGateOtherServices(t *testing.T) {
	for _, protocol := range []controlv1.ServiceProtocol{controlv1.ServiceProtocolHTTP, "postgres", "mysql", "tcp", "kubernetes"} {
		t.Run(string(protocol), func(t *testing.T) {
			for _, public := range []bool{false, true} {
				if protocol == controlv1.ServiceProtocolHTTP && public {
					continue
				}
				p := assignmentPublisher{
					ServerDiscovery: serverDiscoveryFunc(func(context.Context) (controlv1.ControlDiscovery, error) {
						t.Fatal("unrelated service queried browser discovery")
						return controlv1.ControlDiscovery{}, nil
					})}
				assignment, native, control := lookupFixture(t)
				assignment.Configuration = controlv1.ProjectServiceConfiguration{Protocol: &protocol, Target: "127.0.0.1:3000", Public: &public}
				control.lookupErr = publisheridentity.ErrScope
				if err := p.publish(t.Context(), assignment, service.RunConfig{}, native); !errors.Is(err, control.lookupErr) {
					t.Fatal("unrelated service did not reach its independent identity validation", err)
				}
			}
		})
	}
}

type failedAssignmentLookup struct {
	*runtimeFixture
	t         *testing.T
	lookupErr error
}

func (c *failedAssignmentLookup) GetPublisherService(ctx context.Context, id, token string) (controlv1.Service, error) {
	grant := c.lease.Assignments[0].GrantId
	if ctx != c.t.Context() || token != grant || id != c.envs[grant].Services[0].ServiceId {
		c.t.Fatal("service preparation changed its context or exact selection")
	}
	return controlv1.Service{}, c.lookupErr
}

func lookupFixture(t *testing.T) (controlv1.DeploymentPublisherServiceAssignment, *publisheridentity.Native, *failedAssignmentLookup) {
	t.Helper()
	_, fixture := runtimeForTest(t, 1)
	control := &failedAssignmentLookup{runtimeFixture: fixture, t: t}
	private := publisherproof.NewKeyFromSeed(make([]byte, publisherproof.SeedSize))
	var err error
	fixture.key, err = private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	lease := fixture.lease
	a := fixture.envs[lease.Assignments[0].GrantId].Services[0]
	native, err := publisheridentity.NewAssignedService(control, fixture, private, lease.TeamId, lease.PublisherIdentityId, lease.KeyId, a.GrantId, a.ServiceId)
	if err != nil {
		t.Fatal(err)
	}
	return a, native, control
}

func TestServiceAssignmentPropagatesSavedServiceFailure(t *testing.T) {
	a, native, control := lookupFixture(t)
	var p assignmentPublisher
	failure := errors.New("saved service unavailable")
	a.Configuration = controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP), Target: "http://127.0.0.1:3000", Public: new(true)}
	control.lookupErr = publisheridentity.ErrScope
	p.ServerDiscovery = serverDiscoveryFunc(func(context.Context) (controlv1.ControlDiscovery, error) {
		return controlv1.ControlDiscovery{BrowserLoginAvailable: new(true)}, nil
	})
	if err := p.publish(t.Context(), a, service.RunConfig{}, native); !errors.Is(err, publisheridentity.ErrScope) {
		t.Fatal("service assignment accepted unauthorized service lookup", err)
	}
	// the saved-service lookup is the current preparation boundary. the fixture
	// also checks that it receives this exact operation context.
	control.lookupErr = failure
	if err := p.publish(t.Context(), a, service.RunConfig{}, native); !errors.Is(err, failure) {
		t.Fatal("service assignment hid saved-service lookup failure", err)
	}
}

func TestAssignmentPublisherRejectsInvalidAssignmentBeforeIdentityPreparation(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*controlv1.DeploymentPublisherServiceAssignment)
	}{
		{"app-owned target", func(a *controlv1.DeploymentPublisherServiceAssignment) {
			a.Configuration.Target = "app"
		}},
		{"invalid protocol", func(a *controlv1.DeploymentPublisherServiceAssignment) {
			a.Configuration.Protocol = new(controlv1.ServiceProtocol("invalid"))
		}},
		{"missing protocol", func(a *controlv1.DeploymentPublisherServiceAssignment) {
			a.Configuration.Protocol = nil
		}},
		{"missing trust revision", func(a *controlv1.DeploymentPublisherServiceAssignment) { a.TrustRevision = 0 }},
		{"negative trust revision", func(a *controlv1.DeploymentPublisherServiceAssignment) { a.TrustRevision = -1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			assignment := controlv1.DeploymentPublisherServiceAssignment{TrustRevision: 1, Configuration: controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocol("http"))}}
			test.change(&assignment)
			// no identity capabilities are supplied: validation must reject the
			// assignment before attempting native identity or target preparation.
			err := (assignmentPublisher{}).publish(t.Context(), assignment, service.RunConfig{}, nil)
			if !errors.Is(err, ErrAssignment) {
				t.Fatal("invalid assignment reached identity preparation", err)
			}
		})
	}
}
