package deployment

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type appOwner struct {
	team, project, environment string
	assignment                 string
	serve                      func(context.Context, *AppPublisher) error
}

func selectApp(project, environment string) (controlv1.IntegrationAppSelection, error) {
	team, key, ok := strings.Cut(project, "/")
	if !ok || !naming.ValidAuthorityLabel(team) || !naming.ValidProjectKey(key) || !naming.ValidServiceName(environment) ||
		environment == "local" {
		return controlv1.IntegrationAppSelection{}, ErrAssignment
	}
	return controlv1.IntegrationAppSelection{Team: team, Project: key, Environment: environment}, nil
}

// ServeApps runs an SDK listener or handler under the same process lease
// and assignment watch as a socket publisher.
func (r IntegrationProcess) ServeApps(ctx context.Context, project, environment string, serve func(context.Context, *AppPublisher) error) error {
	app, err := selectApp(project, environment)
	if err != nil || serve == nil || r.Withdraw != nil || r.ActivationID != "" {
		return ErrAssignment
	}
	r.apps = &appOwner{team: app.Team, project: app.Project, environment: app.Environment, serve: serve}
	return r.serve(ctx, nil)
}

// names select once. renaming keeps a running app attached to the original
// assignment, but even a move away and back requires a new publisher.
func (a *appOwner) checkScope(lease controlv1.IntegrationPublisherLease) error {
	if len(lease.Assignments) != 1 {
		return ErrAssignment
	}
	selected := lease.Assignments[0]
	if a.assignment == "" {
		if lease.Team != a.team || selected.Project != a.project || selected.Name != a.environment {
			return ErrAssignment
		}
		a.assignment = selected.AssignmentId
	} else if a.assignment != selected.AssignmentId {
		return ErrAssignment
	}
	return nil
}

// AppPublisher lends each app worker a single assigned service. the SDK
// receives neither the signing key nor any assignment or target inventory.
type AppPublisher struct {
	PublisherID, EnvironmentID string
	control                    IntegrationControl
	authority                  IntegrationAuthority
	key                        publisherproof.PrivateKey
	keyID                      string
	scope                      controlv1.IntegrationPublisherAssignment
	store                      assignmentCertificates
	signal                     func()
	mu                         sync.Mutex
	services                   map[string]*appBinding
	active                     map[string]*appBinding
}

type appBinding struct {
	assignment controlv1.DeploymentPublisherServiceAssignment
	ctx        context.Context
	cancel     context.CancelFunc
	status     service.RunStatus
}

func (p *AppPublisher) update(fence context.Context, services map[string]controlv1.DeploymentPublisherServiceAssignment) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.services == nil {
		p.services = make(map[string]*appBinding)
		p.active = make(map[string]*appBinding)
	}
	for name, current := range p.services {
		if !sameBinding(current.assignment, services[current.assignment.ServiceId]) {
			current.cancel()
			delete(p.services, name)
		}
	}
	for _, a := range services {
		if a.Configuration.Target != "app" || a.Configuration.TargetDiscovery != nil || *a.Configuration.Protocol != controlv1.ServiceProtocolHTTP {
			return ErrAssignment
		}
		if p.services[a.Service] == nil {
			ctx, cancel := context.WithCancel(fence)
			p.services[a.Service] = &appBinding{ctx: ctx, cancel: cancel, assignment: a}
		}
	}
	return nil
}

func (p *AppPublisher) status(lease controlv1.IntegrationPublisherLease) IntegrationStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := IntegrationStatus{DisplayID: lease.DisplayId, LeaseExpiresAt: lease.ExpiresAt, Current: true, Assignments: 1}
	for name, binding := range p.active {
		s.Services++
		s.ActiveStreams += binding.status.ActiveStreams
		if binding.status.Ready && p.services[name] == binding {
			s.Ready++
		}
	}
	return s
}

type AppService struct {
	Native    *identity.Native
	Service   controlv1.Service
	Config    service.RunConfig
	Authority context.Context
	Release   func(context.Context) error
}

// Prepare rechecks the binding at registration, including the gap between
// watch updates. changing an app to a socket target need not change its ID.
func (p *AppPublisher) Prepare(ctx context.Context, name string) (result AppService, err error) {
	p.mu.Lock()
	b := p.services[name]
	if b == nil || p.active[name] != nil || b.ctx.Err() != nil {
		p.mu.Unlock()
		return result, identity.ErrScope
	}
	// retain the slot across a watch replacement until the old worker joins.
	p.active[name] = b
	p.mu.Unlock()
	p.signal()
	release := sync.OnceFunc(func() {
		p.mu.Lock()
		delete(p.active, name)
		b.status = service.RunStatus{}
		p.mu.Unlock()
		p.signal()
	})
	defer func() {
		if err != nil {
			release()
		}
	}()
	a := b.assignment
	native, err := identity.NewAssignedService(p.control, p.authority, p.key, p.store.team, p.PublisherID, p.keyID, a.GrantId, a.ServiceId)
	if err != nil {
		return result, err
	}
	native, err = native.WithTraffic(assignmentTraffic(a))
	if err != nil {
		return result, err
	}
	token, err := native.Access(ctx)
	if err != nil {
		return result, err
	}
	env, err := p.control.GetAssignedEnvironment(ctx, token)
	if err != nil {
		return result, err
	}
	check := environmentWatch{scope: p.scope}
	if check.update(env) != nil || !sameBinding(a, check.services[a.ServiceId]) {
		return result, identity.ErrScope
	}
	saved, err := native.GetPublisherService(ctx, a.ServiceId, token)
	if err != nil {
		return result, err
	}
	if saved.TrustRevision != a.TrustRevision || saved.Protocol != controlv1.ServiceProtocolHTTP ||
		identity.TargetSecurity(saved.TargetSecurity) != identity.TargetSecurity(a.Configuration.TargetSecurity) || b.ctx.Err() != nil {
		return result, identity.ErrScope
	}
	cfg := service.RunConfig{Control: native, Access: native.Access, CertificateStore: p.store,
		PublisherIdentityID: p.PublisherID, PublisherGrantID: a.GrantId, PublisherKeyID: p.keyID,
		ServiceID: saved.Id, Metadata: identity.ServiceMetadata(saved),
		ObserveReadiness: func(status service.RunStatus) {
			p.mu.Lock()
			b.status = status
			p.mu.Unlock()
			p.signal()
		}}
	if regions := check.services[a.ServiceId].PreferredRegions; regions != nil {
		cfg.PreferredRegions = slices.Clone(*regions)
	}
	return AppService{native, saved, cfg, b.ctx, func(context.Context) error { release(); return nil }}, nil
}
