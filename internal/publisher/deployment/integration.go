package deployment

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

var ErrAssignment = errors.New("publisher assignment does not match the selected environment or revision")

type ServerDiscovery interface {
	Discovery(context.Context) (controlv1.ControlDiscovery, error)
}

type IntegrationControl interface {
	identity.ServiceControl
	ServerDiscovery
	RegisterIntegrationPublisher(context.Context, controlv1.IntegrationPublisherRequest) (controlv1.IntegrationPublisherLease, error)
	GetAssignedEnvironment(context.Context, string) (controlv1.AssignedEnvironment, error)
	FinishPublisherActivation(context.Context, string) error
}

type IntegrationAuthority interface {
	identity.AssertionExchanger
	ExchangePublisherToken(context.Context, string, string, string, publisherproof.PrivateKey) (authorityv1.PublisherTokenResponse, error)
}

// the provider signs a registration for this exact process. the installation
// key and AWS credentials stay with the provider, outside service workers.
type Evidence func(context.Context, string, controlv1.IntegrationPublisherRequest, time.Time) (controlv1.IntegrationEvidence, error)

// IntegrationProcess owns the disposable key, lease and assignment watches
// for both native and portable publishers.
type IntegrationProcess struct {
	trackLease bool
	apps       *appOwner
	Control    IntegrationControl
	Authority  IntegrationAuthority
	Reference  string
	// only a restored VM has an activation and a preselected assignment.
	ActivationID, AssignmentID string
	Evidence                   Evidence
	Certificates               certificatestore.Records
	Protection                 service.VisitorProtection
	Withdraw                   <-chan time.Time
	ShutdownContext            context.Context
	ShutdownDeadline           func() time.Time
	RelayQUIC, RelayWebSocket  muxsession.Connector
	PublicationFailed          func(serviceID string, err error)
	// Observe runs on the reconciliation loop and must return promptly.
	Observe func(IntegrationStatus)
}

type IntegrationStatus struct {
	DisplayID                                           string
	Assignments, Services, Ready, Failed, ActiveStreams int
	Current, PendingApproval                            bool
	DrainUntil                                          time.Time
	LeaseExpiresAt                                      time.Time
}

type assignmentCertificates struct {
	records                             certificatestore.Records
	origin, team, publisher, assignment string
}

func (s assignmentCertificates) CertificatesForPublisher(team, publisher string, plan controlv1.CertificatePlan) (*certificatestore.CertificateCache, error) {
	if team != s.team || publisher != s.publisher {
		return nil, ErrAssignment
	}
	return certificatestore.NewShared(s.records, s.origin, team, s.assignment, plan)
}

type publication func(context.Context, controlv1.DeploymentPublisherServiceAssignment, service.RunConfig, *identity.Native) error

func assignmentTraffic(assignment controlv1.DeploymentPublisherServiceAssignment) *trafficlimits.Selection {
	selected := assignment.Configuration.Traffic
	if selected == nil {
		return nil
	}
	return &trafficlimits.Selection{
		Connections: selected.Connections, Rate: selected.Rate, RatePer: selected.RatePer, Burst: selected.Burst,
		UploadBytes: selected.UploadBytes, DownloadBytes: selected.DownloadBytes,
		TotalConnections: selected.TotalConnections, TotalUploadBytes: selected.TotalUploadBytes, TotalDownloadBytes: selected.TotalDownloadBytes,
	}
}

func temporaryControlError(err error) bool {
	if errors.Is(err, clientcontrol.ErrUnavailable) || errors.Is(err, clientcontrol.ErrRateLimited) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	reason, _ := failure.ReasonOf(err)
	return reason == failure.ServerUnavailable || reason == failure.ServerRateLimited
}

type registration struct {
	lease   controlv1.IntegrationPublisherLease
	err     error
	pending bool
}

func (r IntegrationProcess) register(ctx context.Context, private publisherproof.PrivateKey) (controlv1.IntegrationPublisherLease, error) {
	var empty controlv1.IntegrationPublisherLease
	origin := r.Control.ControlURL()
	now := time.Now()
	var app *controlv1.IntegrationAppSelection
	if r.apps != nil {
		app = &controlv1.IntegrationAppSelection{Team: r.apps.team, Project: r.apps.project, Environment: r.apps.environment}
	}
	body, err := integrationproof.Registration(origin, r.Reference, r.ActivationID, app, private, now)
	if err != nil {
		return empty, err
	}
	body.Evidence, err = r.Evidence(ctx, origin, body, now)
	if err != nil {
		return empty, err
	}
	lease, err := r.Control.RegisterIntegrationPublisher(ctx, body)
	if err != nil {
		return empty, err
	}
	if !opaqueid.Valid(lease.TeamId, opaqueid.TeamPrefix) || !opaqueid.Valid(lease.PublisherIdentityId, opaqueid.PublisherIdentityPrefix) ||
		!opaqueid.Valid(lease.KeyId, opaqueid.PublisherIdentityKeyPrefix) || !naming.ValidPublisherDisplayID(lease.DisplayId) || lease.Assignments == nil ||
		!lease.ExpiresAt.After(time.Now()) || lease.ExpiresAt.After(now.Add(2*time.Minute)) ||
		r.ActivationID != "" && (len(lease.Assignments) != 1 || lease.Assignments[0].AssignmentId != r.AssignmentID) {
		return empty, ErrAssignment
	}
	ids, envs, grants := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range lease.Assignments {
		if !opaqueid.Valid(a.AssignmentId, opaqueid.IntegrationAssignmentPrefix) || !opaqueid.Valid(a.GrantId, opaqueid.PublisherGrantPrefix) ||
			!opaqueid.Valid(a.EnvironmentId, "dpl_") || ids[a.AssignmentId] || envs[a.EnvironmentId] || grants[a.GrantId] {
			return empty, ErrAssignment
		}
		ids[a.AssignmentId], envs[a.EnvironmentId], grants[a.GrantId] = true, true, true
	}
	return lease, nil
}

// a pending installation can start before browser approval. once registered,
// an explicit denial ends this process. a failed check never extends its lease.
func (r IntegrationProcess) renew(ctx context.Context, private publisherproof.PrivateKey, out chan<- registration) {
	registered := false
	for ctx.Err() == nil {
		check, cancel := context.WithTimeout(ctx, 15*time.Second)
		lease, err := r.register(check, private)
		cancel()
		delay := 3 * time.Second
		// an early VM hook can race the launch confirmation. only verified
		// installations waiting for team approval report pending health.
		confirming := !registered && r.ActivationID != "" && errors.Is(err, clientcontrol.ErrUnauthenticated)
		pending := !registered && r.ActivationID == "" && errors.Is(err, clientcontrol.ErrStatusConflict)
		if !confirming && !temporaryControlError(err) && !errors.Is(err, integrationproof.ErrUnavailable) {
			select {
			case out <- registration{lease, err, pending}:
			case <-ctx.Done():
				return
			}
			if pending {
				delay = 10 * time.Second
			} else if err != nil {
				return
			} else {
				registered = true
				delay = min(30*time.Second, time.Until(lease.ExpiresAt)/2)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(time.Second, delay)):
		}
	}
}

type environmentWatch struct {
	scope    controlv1.IntegrationPublisherAssignment
	cancel   context.CancelFunc
	revision int64
	services map[string]controlv1.DeploymentPublisherServiceAssignment
	failed   map[string]publicationFailure
}

type publicationFailure struct{ waitForChange bool }

// an unchanged watch response must not silently accept replacement cloud
// resources or trust roots. other assignments on this process keep running.
func publicationFailureFor(err error) publicationFailure {
	reason, _ := failure.ReasonOf(err)
	switch reason {
	case failure.TargetDiscoveryChanged, failure.TargetDiscoveryInvalid, failure.TargetDiscoveryDenied,
		failure.TargetDiscoveryAuthentication, failure.TargetDiscoveryNotFound, failure.TargetDiscoveryMetadata:
		return publicationFailure{waitForChange: true}
	}
	return publicationFailure{}
}

type environmentUpdate struct {
	watch *environmentWatch
	env   controlv1.AssignedEnvironment
	err   error
}

// a slow environment cannot delay lease renewal, retirement, or another
// environment. token expiration is independent of the renewable process lease.
func (r IntegrationProcess) watch(ctx context.Context, lease controlv1.IntegrationPublisherLease, key publisherproof.PrivateKey, w *environmentWatch, out chan<- environmentUpdate) {
	var token string
	var until time.Time
	for ctx.Err() == nil {
		var env controlv1.AssignedEnvironment
		var err error
		if time.Until(until) < 10*time.Second {
			start := time.Now()
			var access authorityv1.PublisherTokenResponse
			access, err = r.Authority.ExchangePublisherToken(ctx, lease.PublisherIdentityId, w.scope.GrantId, lease.KeyId, key)
			if err == nil {
				token, until = access.AccessToken, start.Add(time.Duration(access.ExpiresIn)*time.Second)
			}
		}
		if err == nil {
			env, err = r.Control.GetAssignedEnvironment(ctx, token)
		}
		if !temporaryControlError(err) && !errors.Is(err, clientauthority.ErrUnavailable) && !errors.Is(err, clientauthority.ErrRateLimited) {
			select {
			case out <- environmentUpdate{w, env, err}:
			case <-ctx.Done():
				return
			}
		}
		if err != nil {
			until = time.Time{}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (w *environmentWatch) update(env controlv1.AssignedEnvironment) error {
	if env.AssignmentId != w.scope.AssignmentId || env.EnvironmentId != w.scope.EnvironmentId || env.Name == "" || env.Name == "local" ||
		env.Project == "" || env.Revision < 1 || env.Revision < w.revision || env.Services == nil {
		return ErrAssignment
	}
	next := make(map[string]controlv1.DeploymentPublisherServiceAssignment, len(env.Services))
	names := make(map[string]bool, len(env.Services))
	for _, s := range env.Services {
		if s.GrantId != w.scope.GrantId || !opaqueid.Valid(s.ServiceId, opaqueid.ServicePrefix) || names[s.Service] ||
			s.Service == "" || next[s.ServiceId].Service != "" || s.TrustRevision < 1 || s.Configuration.Protocol == nil || !s.Configuration.Protocol.Valid() {
			return ErrAssignment
		}
		next[s.ServiceId], names[s.Service] = s, true
	}
	for id := range w.failed {
		if !sameBinding(next[id], w.services[id]) {
			delete(w.failed, id)
		}
	}
	w.revision, w.services = env.Revision, next
	return nil
}

type integrationRun struct {
	watch    *environmentWatch
	binding  controlv1.DeploymentPublisherServiceAssignment
	cancel   context.CancelFunc
	withdraw chan time.Time
	status   atomic.Pointer[service.RunStatus]
	done     chan struct{}
	err      error
	stopping bool
}

func (w *integrationRun) matches(next controlv1.DeploymentPublisherServiceAssignment) bool {
	return sameBinding(w.binding, next)
}

func sameBinding(current, next controlv1.DeploymentPublisherServiceAssignment) bool {
	// placement preferences apply to the next run, not open connections.
	current.PreferredRegions, next.PreferredRegions = nil, nil
	return reflect.DeepEqual(current, next)
}

var ErrPublisherExpired = errors.New("integration publisher lease expired")

// the timer fences live work and in-flight cleanup even when an observer or
// a join is blocked. a callback that has already started cannot be reset.
type publisherFence struct {
	timer  *time.Timer
	done   chan struct{}
	cancel func(error)
}

func (f *publisherFence) arm(until time.Time, cause error) bool {
	if f.timer != nil && !f.stop() {
		return false
	}
	f.done = make(chan struct{})
	f.timer = time.AfterFunc(time.Until(until), func() {
		defer close(f.done)
		f.cancel(cause)
	})
	return true
}

func (f *publisherFence) stop() bool {
	if f.timer != nil && !f.timer.Stop() {
		<-f.done
		return false
	}
	return true
}

func (r IntegrationProcess) serve(parent context.Context, publish publication) (result error) {
	if r.Control == nil || r.Authority == nil || r.Evidence == nil || r.Certificates == nil ||
		!opaqueid.Valid(r.Reference, opaqueid.IntegrationSetupPrefix) || (r.ActivationID == "") != (r.AssignmentID == "") ||
		r.ActivationID != "" && (!opaqueid.Valid(r.ActivationID, opaqueid.ActivationPrefix) || !opaqueid.Valid(r.AssignmentID, opaqueid.IntegrationAssignmentPrefix)) {
		return ErrAssignment
	}
	_, key, err := publisherproof.GenerateKey()
	if err != nil {
		return err
	}
	defer clear(key)
	ctx, cancel := context.WithCancel(parent)
	cleanup := r.ShutdownContext
	if cleanup == nil {
		cleanup = context.WithoutCancel(parent)
	}
	fence, expire := context.WithCancelCause(cleanup)
	defer expire(nil)
	stop := func(err error) { expire(err); cancel() }
	authority := publisherFence{cancel: stop}
	retirement := publisherFence{cancel: stop}
	var wg sync.WaitGroup
	watches := map[string]*environmentWatch{}
	runs := map[string]*integrationRun{}
	checks := make(chan registration)
	updates := make(chan environmentUpdate)
	changed := make(chan struct{}, 1)
	signal := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	wg.Go(func() { r.renew(ctx, key, checks) })
	var lease controlv1.IntegrationPublisherLease
	var drain time.Time
	var apps *AppPublisher
	var appErr error
	defer func() {
		cancel()
		wg.Wait()
		authority.stop()
		retirement.stop()
		result = errors.Join(result, context.Cause(fence), appErr)
		for _, worker := range runs {
			result = errors.Join(result, worker.err)
		}
		if r.ActivationID != "" && len(lease.Assignments) == 1 && !drain.IsZero() && lease.ExpiresAt.After(time.Now()) {
			// service runs must retain their authority through physical close.
			// relinquish it only once all workers have joined.
			finish, stop := context.WithTimeout(parent, min(time.Until(lease.ExpiresAt), 5*time.Second))
			token, err := r.Authority.ExchangePublisherAssertion(finish, lease.PublisherIdentityId, lease.Assignments[0].GrantId, lease.KeyId, key)
			if err == nil {
				err = r.Control.FinishPublisherActivation(finish, token)
			}
			stop()
			result = errors.Join(result, err)
		}
		if r.Observe != nil {
			r.Observe(IntegrationStatus{})
		}
	}()
	withdraw := r.Withdraw
	var last IntegrationStatus
	for {
		var refresh *environmentWatch
		select {
		case <-ctx.Done():
			return result
		case <-fence.Done():
			return result
		case until, ok := <-withdraw:
			withdraw = nil
			if !ok {
				continue
			}
			if !until.After(time.Now()) {
				stop(context.DeadlineExceeded)
				return result
			}
			drain = until
			retirement.arm(until, context.DeadlineExceeded)
			for _, worker := range runs {
				worker.withdraw <- until
			}
		case check := <-checks:
			if check.pending {
				if r.Observe != nil && !last.PendingApproval {
					last = IntegrationStatus{PendingApproval: true}
					r.Observe(last)
				}
				continue
			}
			if check.err != nil {
				stop(check.err)
				return result
			}
			next := check.lease
			if lease.PublisherIdentityId != "" && (!lease.ExpiresAt.After(time.Now()) || next.TeamId != lease.TeamId ||
				next.DisplayId != lease.DisplayId || next.KeyId != lease.KeyId || next.PublisherIdentityId != lease.PublisherIdentityId ||
				next.ExpiresAt.Before(lease.ExpiresAt)) || !authority.arm(next.ExpiresAt, ErrPublisherExpired) {
				stop(ErrPublisherExpired)
				return result
			}
			lease = next
			if r.apps != nil {
				if err := r.apps.checkScope(lease); err != nil {
					stop(err)
					return result
				}
			}
			current := make(map[string]*environmentWatch, len(lease.Assignments))
			for _, scope := range lease.Assignments {
				w := watches[scope.AssignmentId]
				if w == nil && drain.IsZero() {
					watchCtx, stop := context.WithCancel(ctx)
					w = &environmentWatch{scope: scope, cancel: stop, failed: map[string]publicationFailure{}}
					wg.Go(func() { r.watch(watchCtx, next, key, w, updates) })
				}
				if w != nil {
					if w.scope.GrantId != scope.GrantId || w.scope.EnvironmentId != scope.EnvironmentId {
						stop(ErrAssignment)
						return result
					}
					current[scope.AssignmentId] = w
				}
			}
			for id, w := range watches {
				if current[id] == nil {
					w.cancel()
				}
			}
			watches = current
		case msg := <-updates:
			w := msg.watch
			if watches[w.scope.AssignmentId] != w {
				continue
			}
			if msg.err != nil {
				if r.apps != nil {
					stop(msg.err)
					return result
				}
				// reassignment can precede the next registration. stop just
				// this assignment while the other environments keep serving.
				w.services = nil
				clear(w.failed)
			} else {
				if err := w.update(msg.env); err != nil {
					stop(err)
					return result
				}
				refresh = w
			}
		case <-changed:
		}
		if ctx.Err() != nil {
			return result
		}
		if !lease.ExpiresAt.IsZero() && !lease.ExpiresAt.After(time.Now()) {
			stop(ErrPublisherExpired)
			return result
		}
		if r.apps != nil {
			if refresh != nil {
				first := apps == nil
				if first {
					apps = &AppPublisher{PublisherID: lease.PublisherIdentityId, EnvironmentID: refresh.scope.EnvironmentId,
						control: r.Control, authority: r.Authority, key: key, keyID: lease.KeyId, scope: refresh.scope, signal: signal,
						store: assignmentCertificates{r.Certificates, r.Control.ControlURL(), lease.TeamId, lease.PublisherIdentityId, refresh.scope.AssignmentId}}
				}
				if err := apps.update(fence, refresh.services); err != nil {
					stop(err)
					return result
				}
				if first {
					wg.Go(func() {
						appErr = r.apps.serve(ctx, apps)
						cancel()
					})
				}
			}
			if apps != nil && r.Observe != nil {
				if status := apps.status(lease); status != last {
					last = status
					r.Observe(status)
				}
			}
			continue
		}
		for id, worker := range runs {
			w := worker.watch
			if watches[w.scope.AssignmentId] != w || !worker.matches(w.services[id]) {
				worker.stopping = true
				worker.cancel()
			}
			if s := worker.status.Load(); s != nil && s.Ready {
				delete(w.failed, id)
			}
			select {
			case <-worker.done:
				worker.cancel()
				delete(runs, id)
				if worker.err != nil {
					if worker.stopping || !drain.IsZero() || ctx.Err() != nil {
						result = errors.Join(result, worker.err)
					} else {
						// report the first failure until recovery. a failed
						// target must not stop unrelated environments.
						if _, reported := w.failed[id]; !reported && r.PublicationFailed != nil {
							r.PublicationFailed(id, worker.err)
						}
						w.failed[id] = publicationFailureFor(worker.err)
					}
				}
			default:
			}
		}
		if !drain.IsZero() && len(runs) == 0 {
			return result
		}
		if refresh != nil && drain.IsZero() {
			for id, binding := range refresh.services {
				if ctx.Err() != nil {
					return result
				}
				if runs[id] != nil || refresh.failed[id].waitForChange || binding.Configuration.Target == "app" {
					continue
				}
				native, err := identity.NewAssignedService(r.Control, r.Authority, key, lease.TeamId, lease.PublisherIdentityId, lease.KeyId, binding.GrantId, id)
				if err != nil {
					return errors.Join(result, err)
				}
				workerCtx, stop := context.WithCancel(observability.ReplaceIdentity(ctx, observability.Identity{
					TeamID: lease.TeamId, DeploymentID: refresh.scope.EnvironmentId, PublisherIdentityID: lease.PublisherIdentityId, ServiceID: id,
				}))
				worker := &integrationRun{watch: refresh, binding: binding, cancel: stop, withdraw: make(chan time.Time, 1), done: make(chan struct{})}
				runs[id] = worker
				config := service.RunConfig{
					RelayQUIC: r.RelayQUIC, RelayWebSocket: r.RelayWebSocket,
					CertificateStore:  assignmentCertificates{r.Certificates, r.Control.ControlURL(), lease.TeamId, lease.PublisherIdentityId, refresh.scope.AssignmentId},
					VisitorProtection: r.Protection, Withdraw: worker.withdraw, ShutdownContext: fence, ShutdownDeadline: r.ShutdownDeadline,
					ObserveReadiness: func(s service.RunStatus) { worker.status.Store(&s); signal() },
				}
				wg.Go(func() {
					defer signal()
					defer close(worker.done)
					if workerCtx.Err() != nil {
						return
					}
					err := publish(workerCtx, binding, config, native)
					if workerCtx.Err() == nil || !failure.Only(err, workerCtx.Err()) {
						worker.err = err
					}
				})
			}
		}
		if r.Observe != nil {
			status := IntegrationStatus{DisplayID: lease.DisplayId, Assignments: len(watches), Current: lease.PublisherIdentityId != "" && drain.IsZero(), DrainUntil: drain}
			if r.trackLease {
				status.LeaseExpiresAt = lease.ExpiresAt
			}
			for _, w := range watches {
				status.Current = status.Current && w.services != nil
				for _, binding := range w.services {
					if binding.Configuration.Target != "app" {
						status.Services++
					}
				}
				status.Failed += len(w.failed)
			}
			for id, worker := range runs {
				if s := worker.status.Load(); s != nil {
					status.ActiveStreams += s.ActiveStreams
					if s.Ready && !worker.stopping && drain.IsZero() && watches[worker.watch.scope.AssignmentId] == worker.watch && worker.matches(worker.watch.services[id]) {
						status.Ready++
					}
				}
			}
			if status != last {
				r.Observe(status)
				last = status
			}
		}
	}
}
