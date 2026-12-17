package deployment

import (
	"context"
	"errors"
	"fmt"
	"testing"

	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type serverDiscoveryFunc func(context.Context) (controlv1.ControlDiscovery, error)

func (f serverDiscoveryFunc) Discovery(ctx context.Context) (controlv1.ControlDiscovery, error) {
	return f(ctx)
}

func TestPublicHTTPAssignmentRequiresServerDiscovery(t *testing.T) {
	failure := errors.New("discovery unavailable")
	p := AssignmentPublisher{Member: controlv1.DeploymentPublisherIdentity{DeploymentId: "deployment-one", DeploymentName: "production"}}
	a := controlv1.DeploymentPublisherServiceAssignment{
		TrustRevision: 1,
		Configuration: controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP), Target: "http://127.0.0.1:3000", Public: new(true)},
	}
	if err := p.Publish(t.Context(), a, nil, nil); !errors.Is(err, ErrAssignment) {
		t.Fatal("public HTTP assignment accepted missing discovery", err)
	}
	p.ServerDiscovery = serverDiscoveryFunc(func(ctx context.Context) (controlv1.ControlDiscovery, error) {
		if ctx != t.Context() {
			t.Fatal("server discovery lost its operation context")
		}
		return controlv1.ControlDiscovery{}, failure
	})
	if err := p.Publish(t.Context(), a, nil, nil); !errors.Is(err, failure) {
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
				p := AssignmentPublisher{Member: controlv1.DeploymentPublisherIdentity{DeploymentId: "deployment-one", DeploymentName: "production"},
					ServerDiscovery: serverDiscoveryFunc(func(context.Context) (controlv1.ControlDiscovery, error) {
						t.Fatal("unrelated service queried browser discovery")
						return controlv1.ControlDiscovery{}, nil
					})}
				assignment := controlv1.DeploymentPublisherServiceAssignment{TrustRevision: 1,
					Configuration: controlv1.ProjectServiceConfiguration{Protocol: &protocol, Target: "127.0.0.1:3000", Public: &public}}
				if err := p.Publish(t.Context(), assignment, nil, nil); err == nil || errors.Is(err, ErrAssignment) {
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

func TestServiceAssignmentPropagatesSavedServiceFailure(t *testing.T) {
	_, fixture := runtimeForTest(t, 1)
	control := &failedAssignmentLookup{runtimeFixture: fixture, t: t}
	private := publisherproof.NewKeyFromSeed(make([]byte, publisherproof.SeedSize))
	var err error
	fixture.key, err = private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	lease := fixture.lease
	failure := errors.New("saved service unavailable")
	p := AssignmentPublisher{
		Member: controlv1.DeploymentPublisherIdentity{DeploymentId: "deployment-one", DeploymentName: "production",
			PublisherIdentityId: lease.PublisherIdentityId, KeyId: lease.KeyId, TeamId: lease.TeamId},
		Private: private, Authority: fixture,
		Control: publisheridentity.NativeControl{Services: control},
	}
	a := fixture.envs[lease.Assignments[0].GrantId].Services[0]
	a.Configuration = controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP), Target: "http://127.0.0.1:3000", Public: new(true)}
	control.lookupErr = publisheridentity.ErrScope
	p.ServerDiscovery = serverDiscoveryFunc(func(context.Context) (controlv1.ControlDiscovery, error) {
		return controlv1.ControlDiscovery{BrowserLoginAvailable: new(true)}, nil
	})
	if err := p.Publish(t.Context(), a, nil, nil); !errors.Is(err, publisheridentity.ErrScope) {
		t.Fatal("service assignment accepted unauthorized service lookup", err)
	}
	// the saved-service lookup is the current preparation boundary. the fixture
	// also checks that it receives this exact operation context.
	control.lookupErr = failure
	if err := p.Publish(t.Context(), a, nil, nil); !errors.Is(err, failure) {
		t.Fatal("service assignment hid saved-service lookup failure", err)
	}
}

func TestAssignmentPublisherRejectsInvalidAssignmentBeforeIdentityPreparation(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*AssignmentPublisher, *controlv1.DeploymentPublisherServiceAssignment)
	}{
		{"app-owned target", func(_ *AssignmentPublisher, a *controlv1.DeploymentPublisherServiceAssignment) {
			a.Configuration.Target = "app"
		}},
		{"invalid protocol", func(_ *AssignmentPublisher, a *controlv1.DeploymentPublisherServiceAssignment) {
			a.Configuration.Protocol = new(controlv1.ServiceProtocol("invalid"))
		}},
		{"missing protocol", func(_ *AssignmentPublisher, a *controlv1.DeploymentPublisherServiceAssignment) {
			a.Configuration.Protocol = nil
		}},
		{"missing trust revision", func(_ *AssignmentPublisher, a *controlv1.DeploymentPublisherServiceAssignment) { a.TrustRevision = 0 }},
		{"negative trust revision", func(_ *AssignmentPublisher, a *controlv1.DeploymentPublisherServiceAssignment) { a.TrustRevision = -1 }},
		{"missing deployment ID", func(p *AssignmentPublisher, _ *controlv1.DeploymentPublisherServiceAssignment) {
			p.Member.DeploymentId = ""
		}},
		{"empty deployment name", func(p *AssignmentPublisher, _ *controlv1.DeploymentPublisherServiceAssignment) {
			p.Member.DeploymentName = ""
		}},
		{"local deployment", func(p *AssignmentPublisher, _ *controlv1.DeploymentPublisherServiceAssignment) {
			p.Member.DeploymentName = "local"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			assignment := controlv1.DeploymentPublisherServiceAssignment{TrustRevision: 1, Configuration: controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocol("http"))}}
			publisher := AssignmentPublisher{Member: controlv1.DeploymentPublisherIdentity{DeploymentId: "deployment-one", DeploymentName: "application"}}
			test.change(&publisher, &assignment)
			healthCalls := 0
			// no identity capabilities are supplied: validation must reject the
			// assignment before attempting native identity or target preparation.
			err := publisher.Publish(t.Context(), assignment, func(bool) { healthCalls++ }, nil)
			if !errors.Is(err, ErrAssignment) || healthCalls != 0 {
				t.Fatal("invalid assignment reached identity or health preparation", err, healthCalls)
			}
		})
	}
}

func TestAssignmentPublisherFormattingDoesNotExposeSigningKey(t *testing.T) {
	publication := AssignmentPublisher{Private: publisherproof.NewKeyFromSeed(make([]byte, publisherproof.SeedSize))}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, publication); got != "deployment publications" {
			t.Fatal("assignment publisher formatting exposed operation state")
		}
	}
}
