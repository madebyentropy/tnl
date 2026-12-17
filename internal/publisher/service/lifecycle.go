package service

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	clienttelemetry "github.com/madebyentropy/tnl/internal/client/telemetry"
	serviceconfig "github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/inspection"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
	"github.com/madebyentropy/tnl/internal/policy/controloutage"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/policy/tcptarget"
	"github.com/madebyentropy/tnl/internal/policy/visitorlease"
	"github.com/madebyentropy/tnl/internal/publisher/httpaccess"
	"github.com/madebyentropy/tnl/internal/publisher/proxy"
	servicestream "github.com/madebyentropy/tnl/internal/publisher/service/stream"
	"github.com/madebyentropy/tnl/internal/region"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	"github.com/madebyentropy/tnl/internal/security/targettrust"
	"github.com/madebyentropy/tnl/internal/transport/httpstream"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/targettransport"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	telemetryv1 "github.com/madebyentropy/tnl/pkg/api/integrations/telemetry/v1"
	quic "github.com/quic-go/quic-go"
)

// RunControl is the exact service authority boundary. a person
// creates the saved service separately; only the scoped publisher assertion
// prepares and starts runs, and only the run token can renew or close one.
type RunControl interface {
	ManagedControl
	connectorPolicyControl
	ConnectorPeerControl
	GetPublisherService(context.Context, string, string) (controlv1.Service, error)
	PrepareServiceRun(context.Context, string, string, string, controlv1.ServiceRunDeclaration) (controlv1.ServiceRunPreparation, error)
	HeartbeatServiceRun(context.Context, string, string, credentials.ServiceRunToken, controlv1.ServiceRunHeartbeat) (controlv1.ServiceRunState, error)
	CloseServiceRun(context.Context, string, string, credentials.ServiceRunToken) error
	ReportServiceRunObservations(context.Context, string, string, int64, credentials.ServiceRunToken, serviceaudit.Batch) error
}

type SlotSession = tunnel.SlotSession

// Telemetry starts the optional run-owned scope without requiring its native
// collector's database or preference watcher in portable publication.
type Telemetry interface {
	BeginScope(telemetryv1.TransportReportRole) *clienttelemetry.Scope
}

// VisitorProtection holds the hosting task through physical visitor cleanup.
// one task can own several runs. each admission has its own setup deadline.
type VisitorProtection interface {
	Acquire(context.Context) (release func(), err error)
}

type RunConfig struct {
	Telemetry         Telemetry
	VisitorProtection VisitorProtection
	// framework is optional; unknown generated enum values are omitted.
	Framework        telemetryv1.PublicationReadyFramework
	PreferredRegions []string
	PathSelection    pathselection.Mode
	// discovery captures a successful observation made by the composing owner.
	// automatic placement reuses it rather than issuing another control request.
	Discovery *controlv1.ControlDiscovery
	Control   RunControl
	State     LocalState
	// certificate storage is explicit for host publishers. when supplied, no
	// certificate operation consults State or opens a native private directory.
	CertificateStore CertificateStore
	// supplied certificate sources return fresh PEM buffers owned by this run.
	// the worker clears them, persists them in publisher-scoped storage, and
	// polls for replacement. nil retains managed certificate issuance.
	SuppliedCertificate                                   func(context.Context) (CertificateMaterial, error)
	CertificateExport                                     *CertificateExport
	Access                                                func(context.Context) (string, error)
	PublisherIdentityID, PublisherGrantID, PublisherKeyID string
	ServiceID                                             string
	Target                                                string
	Handler                                               http.Handler
	Mounts                                                []proxy.Mount
	// ResolveHTTPTarget captures one HTTP request's target and replacement identity.
	// target trust remains run-approved; discovery with its own TLS uses TargetResolver.
	ResolveHTTPTarget func(*http.Request) (address, identity string, err error)
	InspectionMode    inspection.Mode
	ObserveSummary    inspection.Observer
	AdmitRequest      func(*http.Request) error
	// http admission receives this serving run's validated facts, not mutable
	// preparation state shared with another publication.
	HTTPAdmitRequest func(*http.Request, HTTPRun) error
	// preparation is read-only; its per-request claim commits only after visitor
	// authorization and capacity admission, immediately before app forwarding.
	// owner readiness probes do not prepare or commit application claims.
	HTTPPrepareRequest                     func(*http.Request, HTTPRun) (func(context.Context) error, error)
	ReadinessProof                         func(httpaccess.ReadinessRun) *httpaccess.ReadinessProof
	Feedback                               bool
	PreviewID, ProjectService, ProjectRoot string
	FeedbackProjectID                      string
	Demo                                   bool
	// nil asks the public HTTP owner to observe discovery. a nonnil value
	// captures an earlier successful observation, including disabled or omitted.
	BrowserLoginAvailable *bool
	// http response hooks are built once from validated run facts, not per visitor.
	// inline applications do not use upstream response hooks.
	HTTPResponseHooks func(HTTPRun) httpstream.ResponseHooks
	TargetResolver    TargetResolver
	resolvedTargetTLS *tls.Config
	HeartbeatInterval time.Duration
	DrainTime         time.Duration
	// Withdraw delivers the planned deadline for this exact run. unlike
	// cancellation, it keeps the run renewing until visitors finish.
	Withdraw <-chan time.Time
	// shutdown deadline is owned by the composing operation and includes drain
	// and exact-run cleanup. without an active fence the first value is fixed;
	// with a fence later values may only narrow the first local stop cap.
	ShutdownDeadline func() time.Time
	// shutdown context carries the owner's active expiry fence. cancellation of
	// ordinary publication work must not be used as this cleanup lifetime.
	ShutdownContext context.Context
	Connect         func(context.Context, *Bound, uint8, ConnectOptions) (SlotSession, error)
	// prepared observes validated control facts once, before starting that run.
	Prepared       func(controlv1.ServiceRunPreparation) error
	Ready          func() error
	TransportTLS   *tls.Config
	RelayQUIC      muxsession.Connector
	RelayWebSocket muxsession.Connector
	// WebSocketOnly avoids native UDP resources, including direct discovery.
	WebSocketOnly bool
	// guest trial admission and both relay claims must see the same IPv4.
	RelayIPv4Only bool
	Connectivity  peer.ConnectivityOptions
	// PeerSocket is borrowed by qualification; the default service run owns one.
	PeerSocket       *peer.Socket
	Metadata         controlv1.ServiceMetadata
	StreamCapacity   int32
	Resources        ResourceLimits
	Healthy          func(context.Context) bool
	ObserveReadiness func(RunStatus)
	// observations must return promptly and never receive private causes.
	ObserveDiagnostic func(Diagnostic)
	DemoReset         func()
}

// RunStatus separates current readiness from the one-time Ready notification.
// a failed heartbeat cannot extend LeaseExpiresAt or LastSuccess. target health
// is the local probe result, independent of control configuration and freshness.
type RunStatus struct {
	Ready, TargetHealthy, ConfigurationCurrent bool
	LastCheck, LastSuccess, LeaseExpiresAt     time.Time
	Connected                                  [2]bool
	// transports belong to the connected sessions in this observation, not
	// attempted dials or a remembered transport preference.
	Transports    [2]tunnel.Transport
	Draining      bool
	DrainUntil    time.Time
	ActiveStreams int
}

func (RunConfig) String() string   { return "service publisher configuration" }
func (RunConfig) GoString() string { return "service publisher configuration" }

func (c RunConfig) hasFetchTarget() bool {
	return c.Handler != nil && c.Metadata.Protocol == controlv1.ServiceProtocolHTTP && c.Target == "" &&
		c.TargetResolver == nil && c.Metadata.TargetTls == nil && len(c.Mounts) == 0 && c.ResolveHTTPTarget == nil
}

// Publish keeps the managed certificate lifecycle, two independently claimed
// relay slots and current control heartbeat together. live bytes are never replayed.
func Publish(ctx context.Context, config RunConfig) (result error) {
	config.PathSelection, result = pathselection.Resolve(config.PathSelection, "", "")
	if result != nil {
		return result
	}
	diagnostics := newDiagnosticSink(config.ObserveDiagnostic)
	ctx = context.WithValue(ctx, diagnosticKey{}, diagnostics)
	diagnostics.phase(ctx, "starting", time.Time{})
	defer func() { diagnostics.finish(ctx, "completed", result) }()
	if config.StreamCapacity < 0 || config.StreamCapacity > 1<<20 {
		return ErrPrivateStream
	}
	if config.StreamCapacity != 0 {
		config.Resources.Streams = int(config.StreamCapacity)
	}
	config.Resources, result = config.Resources.Resolve(os.LookupEnv)
	if result != nil {
		return result
	}
	if err := validateFeedbackPlatform(config.Feedback, config.Demo, config.PreviewID); err != nil {
		return err
	}
	if servicestream.HandlerOnly && !config.hasFetchTarget() {
		return ErrPrivateStream
	}
	// disable relay UDP and direct peers without changing the inner QUIC session.
	if !peer.HostUDP || config.WebSocketOnly {
		config.WebSocketOnly = true
		config.RelayQUIC = muxsession.DisabledConnector{}
		config.Connectivity.DisableDirect = true
	}
	config.PreferredRegions, result = region.Preferences(config.PreferredRegions)
	if result != nil {
		return result
	}
	var telemetry *clienttelemetry.Scope
	if config.Telemetry != nil {
		telemetry = config.Telemetry.BeginScope("publisher")
		if config.Control != nil {
			telemetry.Bind(config.Control.ControlURL())
		}
	}
	defer telemetry.Close()
	if config.Control == nil || config.Access == nil || !config.Metadata.Protocol.Valid() || !config.InspectionMode.Valid() || config.DrainTime < 0 ||
		!opaqueid.Valid(config.ServiceID, opaqueid.ServicePrefix) ||
		!opaqueid.Valid(config.PublisherIdentityID, opaqueid.PublisherIdentityPrefix) ||
		!opaqueid.Valid(config.PublisherGrantID, opaqueid.PublisherGrantPrefix) ||
		!opaqueid.Valid(config.PublisherKeyID, opaqueid.PublisherIdentityKeyPrefix) ||
		config.ReadinessProof != nil && config.Metadata.Protocol != controlv1.ServiceProtocolHTTP ||
		config.Feedback && config.Metadata.Protocol != controlv1.ServiceProtocolHTTP ||
		(len(config.Mounts) != 0 || config.ResolveHTTPTarget != nil) &&
			(config.Metadata.Protocol != controlv1.ServiceProtocolHTTP || config.Handler != nil || config.TargetResolver != nil) ||
		config.HTTPResponseHooks != nil && (config.Metadata.Protocol != controlv1.ServiceProtocolHTTP || config.Handler != nil) {
		return ErrPrivateStream
	}
	if config.DrainTime == 0 {
		config.DrainTime = 10 * time.Second
	}
	parentDeadline := config.ShutdownDeadline
	if parentDeadline != nil && config.ShutdownContext == nil {
		parentDeadline = sync.OnceValue(parentDeadline)
	}
	var deadlineMu sync.Mutex
	var shutdownUntil time.Time
	config.ShutdownDeadline = func() time.Time {
		var parent time.Time
		if parentDeadline != nil {
			parent = parentDeadline()
		}
		deadlineMu.Lock()
		defer deadlineMu.Unlock()
		if shutdownUntil.IsZero() {
			shutdownUntil = time.Now().Add(config.DrainTime)
		}
		if !parent.IsZero() && parent.Before(shutdownUntil) {
			shutdownUntil = parent
		}
		return shutdownUntil
	}
	canceled := make(chan struct{})
	stopShutdown := context.AfterFunc(ctx, func() { defer close(canceled); config.ShutdownDeadline() })
	defer func() {
		if !stopShutdown() {
			<-canceled
		}
	}()
	var dialer muxsession.QUICDialer
	var udpErr error
	network := "udp"
	if config.RelayIPv4Only {
		network = "udp4"
	}
	if peer.HostUDP && config.RelayQUIC == nil {
		var transport *muxsession.QUICTransport
		transport, udpErr = muxsession.ListenQUICTransport(network, ":0")
		if udpErr == nil {
			dialer = transport
			defer func() { result = errors.Join(result, transport.Close()) }()
		}
	}
	connectOptions, err := config.connectionOptions(dialer, udpErr)
	if err != nil {
		return err
	}
	var discoveredTLS *tls.Config
	if !servicestream.HandlerOnly && config.TargetResolver != nil {
		var err error
		config.Target, discoveredTLS, err = config.TargetResolver.ResolveTarget(ctx)
		if err != nil {
			return err
		}
		if discoveredTLS == nil {
			return ErrPrivateStream
		}
		config.resolvedTargetTLS = discoveredTLS
	}
	if config.Handler != nil {
		if !config.hasFetchTarget() {
			return ErrPrivateStream
		}
	} else if !servicestream.HandlerOnly {
		if _, err := tcptarget.Normalize(config.Target); err != nil {
			return err
		}
	}
	if config.HeartbeatInterval != 0 && (config.HeartbeatInterval < time.Millisecond || config.HeartbeatInterval > 15*time.Second) {
		return ErrPrivateStream
	}
	key, err := opaqueid.New(opaqueid.IdempotencyPrefix)
	if err != nil {
		return err
	}
	access, err := config.Access(ctx)
	if err != nil {
		return err
	}
	if access == "" {
		return ErrPrivateStream
	}
	approved, err := config.Control.GetPublisherService(ctx, config.ServiceID, access)
	if err != nil {
		return err
	}
	if approved.Endpoint == nil || approved.Id != config.ServiceID || !approved.Enabled || approved.TrustRevision < 1 || approved.EndpointRevision < 1 ||
		approved.Protocol != config.Metadata.Protocol || !samePrivateTrust(approved.TargetTls, config.Metadata.TargetTls) ||
		targetSecurity(approved.TargetSecurity) != targetSecurity(config.Metadata.TargetSecurity) ||
		config.Metadata.TrustRevision != 0 && config.Metadata.TrustRevision != approved.TrustRevision {
		return ErrPrivateStream
	}
	config.Metadata.TrustRevision = approved.TrustRevision
	ctx = observability.NarrowIdentity(ctx, observability.Identity{TeamID: approved.TeamId, PublisherIdentityID: config.PublisherIdentityID, ServiceID: approved.Id})
	exposure := "private"
	if approved.Endpoint.Public {
		exposure = "public"
	}
	protocol, _ := observability.ParseProtocol(string(approved.Protocol))
	ctx = observability.WithFields(ctx, observability.Fields{Component: "publisher", ServiceProtocol: protocol, Exposure: exposure})
	ctx = observability.WithPublisherRecovery(ctx)
	_, startup := observability.PublisherOperation(ctx, "private_startup")
	defer func() { startup(result) }()
	transport := targettransport.Transport{Protocol: serviceconfig.ProtocolName(approved.Protocol)}
	if !servicestream.HandlerOnly {
		trust, err := targetTrust(approved)
		if err != nil {
			return err
		}
		if config.TargetResolver != nil {
			// cloud trust comes from the exact assigned selector's publisher-side
			// discovery, never from a local apply or a saved static CA override.
			if trust != nil {
				return ErrPrivateStream
			}
			transport.TLS = discoveredTLS
		} else {
			transport, err = targettransport.FromTrust(serviceconfig.ProtocolName(approved.Protocol), trust)
			if err != nil {
				return err
			}
		}
	}
	transport.Security = targetSecurity(approved.TargetSecurity)
	if err := transport.Validate(); err != nil {
		return err
	}
	declaration := controlv1.ServiceRunDeclaration{Protocol: config.Metadata.Protocol, TargetTls: config.Metadata.TargetTls, TargetSecurity: config.Metadata.TargetSecurity, TrustRevision: approved.TrustRevision}
	if len(config.PreferredRegions) == 0 {
		config.PreferredRegions, err = measuredPublicationRegions(ctx, &config, connectOptions)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
	}
	if config.Discovery != nil && config.BrowserLoginAvailable == nil {
		config.BrowserLoginAvailable = new(config.Discovery.BrowserLoginAvailable != nil && *config.Discovery.BrowserLoginAvailable)
	}
	if len(config.PreferredRegions) != 0 {
		declaration.PreferredRegions = &config.PreferredRegions
	}
	config.StreamCapacity = int32(config.Resources.Streams)
	if config.Healthy == nil {
		config.Healthy = func(ctx context.Context) bool {
			if servicestream.HandlerOnly || config.Handler != nil {
				return true
			}
			probe, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			target, current := config.Target, transport
			if config.TargetResolver != nil {
				var err error
				target, current.TLS, err = config.TargetResolver.ResolveTarget(probe)
				if err != nil {
					return false
				}
			}
			return current.Preflight(probe, target) == nil
		}
	}
	reservation := runPreparation{config: config, approved: approved, key: key, declaration: declaration}
	defer func() {
		diagnostics.phase(ctx, "close_run", time.Time{})
		err := reservation.close(ctx)
		result = errors.Join(result, err)
		diagnostics.finish(ctx, "close_run", err)
	}()
	preparation, err := reservation.prepare(ctx)
	if err != nil {
		return err
	}
	diagnostics.bind(preparation.ServiceRunId)
	diagnostics.finish(ctx, "prepared", nil)
	var prepared *Prepared
	managedControl := config.Control
	prepared, err = newManagedPrepared(preparation, approved, config)
	if err != nil {
		return err
	}
	if config.CertificateExport != nil {
		unbind, err := config.CertificateExport.bind(ctx, prepared)
		if err != nil {
			return err
		}
		defer unbind()
	}
	if config.Prepared != nil {
		if err := config.Prepared(preparation); err != nil {
			return err
		}
	}
	// uncertain starts retry the exact prepared run, never a new preparation.
	var setup controlv1.ServiceRunSetup
	err = recoverControlResponse(ctx, preparation.ExpiresAt, func(attempt context.Context) error {
		access, err := config.Access(attempt)
		if err != nil {
			return err
		}
		if access == "" {
			return ErrPrivateStream
		}
		setup, err = managedControl.StartServiceRun(attempt, config.ServiceID, preparation.ServiceRunId, access, preparation.RunNumber)
		return err
	})
	if err != nil {
		return err
	}
	if setup.RunToken != preparation.RunToken {
		return ErrPrivateStream
	}
	runToken := credentials.ServiceRunToken(preparation.RunToken)
	// control owns the opaque token's encoding and authorization. Activate
	// requires a nonempty value and binds the setup to this prepared run.
	bound, err := prepared.Activate(setup)
	if err != nil {
		return err
	}
	// caller cancellation requests bounded drain, not authority revocation.
	// the run owner cancels these workers only after visitors have joined.
	runCtx, stopRun := context.WithCancel(context.WithoutCancel(ctx))
	defer stopRun()
	bound.runContext = runCtx
	bound.protection = config.VisitorProtection
	bound.telemetry = telemetry
	bound.connectivityOptions = telemetry.Connectivity(config.Connectivity)
	bound.pathSelection = config.PathSelection
	if peer.HostUDP && !config.Connectivity.DisableDirect {
		// a borrowed socket has no family guarantee. guest relay claims must
		// use the same address family as admission, including after ICE setup.
		if !config.RelayIPv4Only {
			bound.peerSocket = config.PeerSocket
		}
		if bound.peerSocket == nil {
			// UDP is an optimization; a blocked socket leaves relay WSS usable.
			// relay slots retain admitted visitors through caller cancellation.
			// the deferred close follows their bounded drain and joined cleanup.
			bound.peerSocket, _ = peer.ListenSocket(context.WithoutCancel(ctx), network, ":0")
			if bound.peerSocket != nil {
				defer bound.peerSocket.Close()
			}
		}
		if connector, ok := connectOptions.QUIC.(muxsession.QUICConnector); ok && bound.peerSocket != nil && config.RelayQUIC == nil {
			connector.Dialer = bound.peerSocket
			connectOptions.QUIC = connector
		}
	}
	// close and join visitors before flushing their final observations. the
	// reporter outlives caller cancellation but retains a fixed shutdown budget.
	audit, err := serviceaudit.NewQueue(context.WithoutCancel(ctx), serviceaudit.QueueConfig{
		Metrics: observability.FromContext(ctx),
		ObserveFailure: func(value serviceaudit.DeliveryDiagnostic) {
			diagnostics.emit(ctx, Diagnostic{Kind: "lifecycle", Phase: "audit_report", Result: "error", Audit: &value})
		},
		Report: func(ctx context.Context, batch serviceaudit.Batch) error {
			return config.Control.ReportServiceRunObservations(ctx, config.ServiceID, setup.ServiceRunId, setup.RunNumber, runToken, batch)
		},
	})
	if err != nil {
		bound.Invalidate()
		return err
	}
	bound.audit = audit
	defer func() {
		bound.Invalidate()
		until := config.ShutdownDeadline()
		flush, finish := config.cleanupContext(ctx, until)
		defer func() { result = errors.Join(result, finish()) }()
		diagnostics.phase(ctx, "audit", until)
		err := audit.Close(flush)
		result = errors.Join(result, err)
		summary := audit.Diagnostic()
		diagnostics.emit(ctx, Diagnostic{Kind: "lifecycle", Phase: "audit", Result: operatorlog.CauseClass(err), NativeCode: operatorlog.NativeCode(err), Audit: &summary})
	}()
	bound.streamCapacity = int(config.StreamCapacity)
	bound.resources = config.Resources
	var certificateDone <-chan error
	{
		// synchronous discovery and preview setup still belong to the caller.
		// detach that stop request once setup joins; serving workers then retain
		// the run lifetime through admitted visitors' bounded drain.
		startupCtx, stopStartup := context.WithCancel(runCtx)
		defer stopStartup()
		startupCanceled := make(chan struct{})
		detach := context.AfterFunc(ctx, func() { defer close(startupCanceled); stopStartup() })
		maintain, cancel, err := configureServiceRun(startupCtx, config, prepared, setup, managedControl, config.State, audit)
		if !detach() {
			<-startupCanceled
		}
		if err != nil {
			return err
		}
		done := make(chan error, 1)
		certificateDone = done
		go func() { done <- maintain() }()
		defer func() {
			result = errors.Join(result, cancel())
			if certificateDone != nil {
				result = errors.Join(result, serviceWorkerError(<-certificateDone, context.Canceled))
			}
		}()
	}
	status := RunStatus{ConfigurationCurrent: true}
	diagnosticReady := false
	report := func() {
		if status.Ready && !diagnosticReady {
			diagnosticReady = true
			diagnostics.finish(ctx, "ready", nil)
		}
		observability.PublisherReadinessStatus(ctx, status.Ready, status.TargetHealthy, status.ConfigurationCurrent, status.LastCheck, status.LastSuccess)
		if config.ObserveReadiness != nil {
			config.ObserveReadiness(status)
		}
	}
	defer func() {
		status.Ready = false
		status.LastCheck = time.Now()
		report()
	}()
	var servingConfirmation controloutage.Confirmation
	var nextRenewal time.Time
	var lastHealth controlv1.ServiceRunHeartbeat
	heartbeat := func(ctx context.Context) (state controlv1.ServiceRunState, err error) {
		started := time.Now()
		ctx, finish := observability.PublisherOperation(ctx, "private_heartbeat")
		defer func() {
			finish(err)
			if err == nil {
				observability.PublisherLease(ctx, state.PublisherExpiresAt)
			}
		}()
		bound.mu.Lock()
		active := bound.reservedStreams
		bound.mu.Unlock()
		status.ActiveStreams = active
		status.TargetHealthy = config.Healthy(ctx)
		owner := prepared.policyOwner
		var observation, aliasObservation visitorlease.Request
		if owner != nil {
			observation = owner.Lease().Begin()
			observation.Deadline, _ = ctx.Deadline()
		}
		alias := prepared.aliasPolicyOwner
		if alias != nil {
			aliasObservation = alias.Lease().Begin()
			aliasObservation.Deadline, _ = ctx.Deadline()
		}
		health := controlv1.ServiceRunHeartbeat{Healthy: status.TargetHealthy, StreamCapacity: config.StreamCapacity, ActiveStreams: int32(active)}
		if status.Draining {
			health.DrainUntil = new(status.DrainUntil)
		}
		state, err = config.Control.HeartbeatServiceRun(ctx, config.ServiceID, setup.ServiceRunId, runToken, health)
		if err == nil {
			controlUntil := state.PublisherExpiresAt
			var next controloutage.Confirmation
			next, state, err = acceptServingConfirmation(servingConfirmation, started, state, time.Now())
			if err == nil && (state.RenewAfterMs <= 0 || state.RenewAfterMs > int64((1<<63-1)/time.Millisecond)) {
				err = ErrPrivateStream
			}
			if err == nil {
				err = context.Cause(ctx)
			}
			if err == nil {
				err = bound.ApplyHeartbeat(state)
			}
			if err == nil && prepared.refreshFeedbackRetention != nil {
				err = prepared.refreshFeedbackRetention(ctx, state.PublisherExpiresAt)
			}
			if err == nil {
				servingConfirmation = next
				bound.mu.Lock()
				bound.authorityObservedAt, bound.authorityStartedAt = state.ObservedAt, started
				bound.mu.Unlock()
				delay := time.Duration(state.RenewAfterMs) * time.Millisecond
				if config.HeartbeatInterval > 0 {
					delay = min(delay, config.HeartbeatInterval)
				}
				nextRenewal = started.Add(delay)
				lastHealth = health
				if owner != nil {
					owner.ObserveRenewal(observation, state.PolicyConfirmation, state.ObservedAt, controlUntil)
				}
				if alias != nil {
					alias.ObserveRenewal(aliasObservation, state.AliasPolicyConfirmation, state.ObservedAt, controlUntil)
				}
			}
			if err != nil {
				status.ConfigurationCurrent = false
			}
		}
		return state, err
	}
	state, err := heartbeat(ctx)
	if err != nil {
		return err
	}
	if err := bound.PrepareConnectorPolicy(runCtx, config.Control, runToken); err != nil {
		return err
	}
	peers, stopPeers := context.WithCancel(runCtx)
	peersDone := make(chan error, 1)
	go func() { peersDone <- bound.ServeConnectorPeers(peers, config.Control, runToken) }()
	defer func() {
		stopPeers()
		if peersDone != nil {
			result = errors.Join(result, serviceWorkerError(<-peersDone, context.Canceled))
		}
	}()
	paths, err := tunnel.NewSlots(context.WithoutCancel(ctx), tunnel.SlotsConfig{SingleUse: true, Connect: func(ctx context.Context, slot uint8, preferTCP bool) (tunnel.SlotSession, error) {
		options := connectOptions
		options.PreferWebSocket = config.WebSocketOnly || preferTCP
		if config.Connect != nil {
			return config.Connect(ctx, bound, slot, options)
		}
		return bound.ConnectSlot(ctx, slot, options)
	}})
	if err != nil {
		return err
	}
	completed := false
	publisherExpires := state.PublisherExpiresAt
	// a planned withdrawal and final cleanup share a single physical join.
	// workers are fenced synchronously, but their closes cannot block renewal.
	var visitorsJoined chan struct{}
	var visitorErr error
	handoff, stopHandoff := context.WithCancel(ctx)
	drainVisitors := func(until time.Time, planned bool) {
		if visitorsJoined != nil {
			return
		}
		interrupt := bound.fenceDrain(until)
		status.Ready, status.Draining, status.DrainUntil = false, true, until
		status.LastCheck = time.Now()
		report()
		visitorsJoined = make(chan struct{})
		go func() {
			defer close(visitorsJoined)
			diagnostics.phase(ctx, "visitors", until)
			visitorErr = errors.Join(interrupt(), bound.joinDrain())
			if planned && visitorErr == nil {
				bound.awaitPeerRetirement(handoff)
			}
			diagnostics.finish(ctx, "visitors", visitorErr)
		}()
	}
	defer func() {
		stopHandoff()
		until := config.ShutdownDeadline()
		if publisherExpires.Before(until) {
			until = publisherExpires
		}
		if status.Draining && status.DrainUntil.Before(until) {
			until = status.DrainUntil
		}
		diagnostics.phase(ctx, "shutdown_requested", until)
		finish, join := config.cleanupContext(ctx, until)
		defer func() { result = errors.Join(result, join()) }()
		drainVisitors(until, false)
		drained := make(chan error, 1)
		peersJoined := make(chan struct{})
		if peersDone == nil {
			close(peersJoined)
		}
		var invalidationDone <-chan struct{}
		invalidationStarted := false
		invalidate := func() {
			if invalidationStarted {
				return
			}
			invalidationStarted = true
			// fence authority now; never enter a potentially blocking physical
			// close in the owner's failure/deadline selection loop.
			bound.mu.Lock()
			bound.closed = true
			bound.mu.Unlock()
			stopRun()
			done := make(chan struct{})
			invalidationDone = done
			go func() { bound.Invalidate(); close(done) }()
		}
		if result != nil || !completed && ctx.Err() == nil {
			invalidate()
		}
		go func() {
			<-visitorsJoined
			stopPeers()
			<-peersJoined
			diagnostics.phase(ctx, "relay_control", until)
			pathErr := paths.StopAdmissions(finish)
			diagnostics.finish(ctx, "relay_control", pathErr)
			drained <- errors.Join(visitorErr, pathErr)
		}()
		deadline := finish.Done()
	drain:
		for {
			select {
			case err := <-drained:
				drained = nil
				result = errors.Join(result, err)
				if invalidationDone == nil {
					break drain
				}
			case <-invalidationDone:
				invalidationDone = nil
				if drained == nil {
					break drain
				}
			case <-deadline:
				deadline = nil
				result = errors.Join(result, context.DeadlineExceeded)
				invalidate()
			case err := <-certificateDone:
				certificateDone = nil
				result = errors.Join(result, serviceWorkerError(err, context.Canceled))
				invalidate()
			case err := <-peersDone:
				peersDone = nil
				result = errors.Join(result, serviceWorkerError(err, context.Canceled))
				close(peersJoined)
				select {
				case <-visitorsJoined:
					// expected peer retirement after admitted visitors join.
				default:
					invalidate()
				}
			}
		}
		result = errors.Join(result, paths.Close())
	}()
	var assignments [2]string
	setAssignments := func() error {
		for slot := range uint8(2) {
			assignments[slot] = bound.assignmentKey(slot)
			if err := paths.Set(slot, assignments[slot]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := setAssignments(); err != nil {
		return err
	}
	// while starting, DNS, certificates or slots can become ready after an
	// early observation. the longer quiet-run cadence starts after readiness.
	due := nextRenewal
	if startup := time.Now().Add(10 * time.Second); startup.Before(due) {
		due = startup
	}
	renew := time.NewTimer(time.Until(due))
	defer renew.Stop()
	schedule := func(at time.Time) {
		due = at
		renew.Reset(time.Until(at))
	}
	// target health is local. only a change in health or available capacity
	// needs to interrupt a healthy publisher's routine renewal schedule.
	localCheck := time.NewTicker(10 * time.Second)
	defer localCheck.Stop()
	var retryDelay time.Duration
	ready := false
	heartbeatOK := true
	var startupAttempt [2]string
	var startupCheck <-chan time.Time
	var startupTimer *time.Timer
	defer func() {
		if startupTimer != nil {
			startupTimer.Stop()
		}
	}()
	scheduleStartupCheck := func(delay time.Duration) {
		if startupCheck != nil || time.Until(due) <= delay {
			return
		}
		if startupTimer == nil {
			startupTimer = time.NewTimer(delay)
		} else {
			startupTimer.Reset(delay)
		}
		startupCheck = startupTimer.C
	}
	repairDelay := func() time.Duration { return 500*time.Millisecond + rand.N(time.Second) }
	const aliasCheckDelay = time.Second
	aliasPending := func() bool {
		return heartbeatOK && approved.Endpoint.Public && state.EndpointRevision == approved.EndpointRevision &&
			prepared.runHostname != "" && state.RunHostname != nil && *state.RunHostname == prepared.runHostname &&
			state.RunAliasReady != nil && !*state.RunAliasReady
	}
	var observedPendingOnce bool
	refreshHeartbeat := func(early bool) (stop bool, err error) {
		if !state.PublisherExpiresAt.After(time.Now()) {
			return true, ErrPrivateStream
		}
		deadline := state.PublisherExpiresAt
		if status.Draining && status.DrainUntil.Before(deadline) {
			deadline = status.DrainUntil
		}
		if limit := time.Now().Add(5 * time.Second); ready && limit.Before(deadline) {
			deadline = limit
		}
		checkCtx, cancel := context.WithDeadline(ctx, deadline)
		next, err := heartbeat(checkCtx)
		cancel()
		if err != nil {
			heartbeatOK = false
			status.Ready = false
			status.LastCheck = time.Now()
			report()
			if ctx.Err() != nil {
				return true, serviceWorkerError(err, ctx.Err())
			}
			reason, _ := failure.ReasonOf(err)
			if reason != failure.ServerUnavailable && reason != failure.ServerRateLimited && !(ready && failure.Only(err, context.DeadlineExceeded) && state.PublisherExpiresAt.After(time.Now())) {
				return true, err
			}
			if ready || !early {
				retryDelay = min(8*time.Second, max(time.Second, 2*retryDelay))
				delay := retryDelay/2 + rand.N(retryDelay/2)
				if config.HeartbeatInterval > 0 {
					delay = min(delay, config.HeartbeatInterval)
				}
				var limited *clientcontrol.RateLimitError
				if errors.As(err, &limited) {
					delay = max(delay, limited.RetryAfter)
				}
				schedule(time.Now().Add(delay))
			}
			// a surviving slot remains usable only until the last confirmed
			// publisher deadline; retry without reviving stale authority.
			return false, nil
		}
		state = next
		retryDelay = 0
		if startup := time.Now().Add(10 * time.Second); !ready && startup.Before(nextRenewal) {
			nextRenewal = startup
		}
		if !early || nextRenewal.Before(due) {
			schedule(nextRenewal)
		}
		publisherExpires = state.PublisherExpiresAt
		heartbeatOK = true
		if err := setAssignments(); err != nil {
			return true, err
		}
		return false, nil
	}
	localReadiness := func(connected [2]SlotSession, now time.Time) bool {
		// native policies use their own permission port (zero), not an HTTP
		// endpoint shape. every protocol still needs its exact current policy.
		connectionsReady := connected[0] != nil && connected[1] != nil || ready && (connected[0] != nil || connected[1] != nil)
		_, certificateErr := prepared.currentCertificate()
		bound.mu.Lock()
		current := !bound.closed && bound.drainUntil.IsZero()
		bound.mu.Unlock()
		return ctx.Err() == nil && current && prepared.currentPolicy() && certificateErr == nil &&
			status.ConfigurationCurrent && status.TargetHealthy && state.PublisherExpiresAt.After(now) && connectionsReady
	}
	controlReadiness := func() bool {
		endpointReady := !approved.Endpoint.Public || state.PublicEndpointReady && state.EndpointRevision == approved.EndpointRevision
		if approved.Endpoint.Public && prepared.runHostname != "" {
			endpointReady = endpointReady && state.RunHostname != nil && *state.RunHostname == prepared.runHostname &&
				state.RunAliasReady != nil && *state.RunAliasReady
		}
		return endpointReady && state.State == controlv1.ServiceRunStateState("ready") && (state.Healthy == nil || *state.Healthy)
	}
	currentReadiness := func(connected [2]SlotSession, now time.Time) bool {
		return localReadiness(connected, now) && heartbeatOK && controlReadiness()
	}
	withdraw := config.Withdraw
	var cutoff <-chan time.Time
	for {
		connected, changed := paths.Snapshot()
		if ready && heartbeatOK && (connected[0] == nil || connected[1] == nil) {
			// one relay loss may affect a whole fleet. spread early reports and
			// collapse a second loss into the same scheduled renewal. keep asking
			// until placement and connection setup restore both slots: a valid
			// heartbeat can still contain the old closed assignment.
			at := time.Now().Add(repairDelay())
			if at.Before(due) {
				schedule(at)
			}
		}
		status.LastCheck = time.Now()
		status.LeaseExpiresAt = state.PublisherExpiresAt
		status.Connected = [2]bool{connected[0] != nil, connected[1] != nil}
		status.Transports = [2]tunnel.Transport{}
		for slot, session := range connected {
			if session != nil {
				status.Transports[slot] = session.Transport()
			}
		}
		// initial readiness needs both slots; an established run can serve on one
		// while replacing the other, without repeating its one-time notification.
		status.Ready = currentReadiness(connected, status.LastCheck)
		if status.Ready {
			status.LastSuccess = status.LastCheck
		}
		report()
		if status.Ready && !ready {
			// reporting calls user code. it can outlive a deadline or revoke
			// policy, so recheck authority and connected slots before notification.
			current, _ := paths.Snapshot()
			if !currentReadiness(current, time.Now()) {
				status.Ready, status.LastCheck = false, time.Now()
				report()
			} else {
				if config.Ready != nil {
					if err := config.Ready(); err != nil {
						return err
					}
				}
				ready = true
				payload := telemetryv1.PublicationReady{ServerKind: telemetryv1.SelfHosted, PublishMode: telemetryv1.App}
				if config.Control.ControlURL() == naming.DefaultControlURL {
					payload.ServerKind = telemetryv1.Hosted
				}
				if config.Demo {
					payload.PublishMode = telemetryv1.Demo
				}
				if framework := config.Framework; framework.Valid() {
					payload.Framework = &framework
				}
				telemetry.Ready(payload)
				telemetry.Active()
				startup(nil)
			}
		}
		if !ready && startupAttempt != assignments && !controlReadiness() {
			// reporting can run user code. confirm current local prerequisites
			// again before spending this pair's one startup attempt.
			current, _ := paths.Snapshot()
			if localReadiness(current, time.Now()) {
				first := startupAttempt == [2]string{}
				startupAttempt = assignments
				if first {
					if stop, err := refreshHeartbeat(true); stop {
						return err
					}
					// dns publication can follow the two slot claims. the next
					// regular tick supersedes any pending startup observation.
					if aliasPending() {
						scheduleStartupCheck(aliasCheckDelay)
					}
					continue
				}
				// the old observation predates the replacement claims. allow
				// relays to report them and spread confirmations across runs.
				scheduleStartupCheck(repairDelay())
			}
		}
		expires := time.NewTimer(time.Until(state.PublisherExpiresAt))
		select {
		case until, ok := <-withdraw:
			expires.Stop()
			withdraw = nil
			if !ok {
				continue
			}
			if !until.After(time.Now()) {
				return context.DeadlineExceeded
			}
			timer := time.NewTimer(time.Until(until))
			defer timer.Stop()
			cutoff = timer.C
			drainVisitors(until, true)
			// publish withdrawal immediately. the local fence also covers
			// stale ingress tables and openings on existing connector peers.
			if stop, err := refreshHeartbeat(false); stop {
				return err
			}
		case <-visitorsJoined:
			expires.Stop()
			completed = true
			return nil
		case <-cutoff:
			expires.Stop()
			return context.DeadlineExceeded
		case <-prepared.serviceHTTPRequests.Completed():
			expires.Stop()
			completed = true
			return nil
		case err := <-peersDone:
			expires.Stop()
			peersDone = nil
			if err == nil {
				return ErrPrivateStream
			}
			return err
		case err := <-certificateDone:
			expires.Stop()
			certificateDone = nil
			return err
		case <-ctx.Done():
			expires.Stop()
			return nil
		case <-expires.C:
			return ErrPrivateStream
		case <-changed:
			expires.Stop()
		case <-prepared.certificateInstalled:
			expires.Stop()
		case <-startupCheck:
			expires.Stop()
			startupCheck = nil
			current, _ := paths.Snapshot()
			if !ready && localReadiness(current, time.Now()) {
				if stop, err := refreshHeartbeat(true); stop {
					return err
				}
				if !observedPendingOnce && aliasPending() {
					observedPendingOnce = true
					scheduleStartupCheck(2 * aliasCheckDelay)
				}
			}
		case <-localCheck.C:
			expires.Stop()
			if ready && heartbeatOK && time.Until(due) > time.Second {
				check, cancel := context.WithDeadline(ctx, state.PublisherExpiresAt)
				healthy := config.Healthy(check)
				cancel()
				bound.mu.Lock()
				full := bound.reservedStreams >= int(config.StreamCapacity)
				bound.mu.Unlock()
				if healthy != lastHealth.Healthy || full != (lastHealth.ActiveStreams >= config.StreamCapacity) {
					schedule(time.Now())
				}
			}
		case <-renew.C:
			expires.Stop()
			startupCheck = nil
			if stop, err := refreshHeartbeat(false); stop {
				return err
			}
		}
	}
}

// an expected stop alone is not failure. inspect the actual causes rather than
// errors.Is, which also matches a join containing an independent failure.
func serviceWorkerError(err, stopped error) error {
	if err == nil || err == stopped {
		return nil
	}
	switch wrapped := err.(type) {
	case *muxsession.QUICTransportCloseError, *servicestream.VisitorTLSCallbackFailure:
		return err
	case *servicestream.VisitorProtocolRefusal, *servicestream.VisitorTLSIOFailure:
		// Abort already normalized identified TLS interruptions. a retained
		// producer wrapper still contains an independent or required failure.
		if stopped == errConnectorAdmissionAbort {
			return err
		}
		if serviceWorkerError(errors.Unwrap(err), stopped) == nil {
			return nil
		}
	case interface{ Unwrap() []error }:
		var failures []error
		for _, cause := range wrapped.Unwrap() {
			failures = append(failures, serviceWorkerError(cause, stopped))
		}
		return errors.Join(failures...)
	case interface{ Unwrap() error }:
		if serviceWorkerError(wrapped.Unwrap(), stopped) == nil {
			return nil
		}
	}
	return err
}

// compose relay trust once for the run, independently of target and visitor TLS.
// supplied connectors must preserve certificate verification for the assigned
// server name even when they redirect the dial address to a local fixture.
func (config RunConfig) connectionOptions(dialer muxsession.QUICDialer, udpErr error) (ConnectOptions, error) {
	streams, err := config.Resources.RelayStreamCapacity()
	if err != nil {
		return ConnectOptions{}, err
	}
	roots := config.TransportTLS
	if roots == nil {
		roots = &tls.Config{MinVersion: tls.VersionTLS13}
	} else {
		if roots.InsecureSkipVerify {
			return ConnectOptions{}, ErrPrivateStream
		}
		roots = roots.Clone()
		roots.MinVersion = max(roots.MinVersion, tls.VersionTLS13)
	}
	options := ConnectOptions{QUIC: config.RelayQUIC, WebSocket: config.RelayWebSocket, PreferWebSocket: config.WebSocketOnly}
	if peer.HostUDP && options.QUIC == nil {
		if udpErr != nil {
			options.QUIC = muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) { return nil, udpErr })
		} else {
			options.QUIC = muxsession.QUICConnector{TLSConfig: roots, Config: muxsession.QUICConfig{Config: &quic.Config{EnableDatagrams: true, MaxIncomingStreams: int64(streams)}}, Dialer: dialer}
		}
	}
	if options.WebSocket == nil {
		options.WebSocket = muxsession.WebSocketConnector{TLSConfig: roots, Config: muxsession.WebSocketConfig{
			IPv4Only: config.RelayIPv4Only, DisableProxy: config.RelayIPv4Only, MaxIncomingStreams: streams,
		}}
	}
	return options, nil
}

// recoverControlResponse keeps an uncertain mutation inside its owning
// invocation. preparation has no locally known deadline until control replies;
// only control can decide whether that exact idempotency key has expired.
// start retries retain the exact endpoint and plan until preparation expires.
func recoverControlResponse(ctx context.Context, expires time.Time, operation func(context.Context) error) error {
	if !expires.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, expires)
		defer cancel()
	}
	delay := 100 * time.Millisecond
	var last error
	canceled := func() error {
		cause := context.Cause(ctx)
		if last == nil || failure.Only(last, ctx.Err()) || failure.Only(last, cause) {
			return cause
		}
		return errors.Join(cause, last)
	}
	for {
		if ctx.Err() != nil {
			return canceled()
		}
		err := operation(ctx)
		last = err
		if err == nil || !transientControlError(err) {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return canceled()
		case <-timer.C:
		}
		delay = min(2*delay, 2*time.Second)
	}
}

func transientControlError(err error) bool {
	if reason, ok := failure.ReasonOf(err); ok {
		return reason == failure.ServerUnavailable || reason == failure.ServerRateLimited
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func samePrivateTrust(left, right *controlv1.ServiceTargetTLS) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	snapshot := func(value *controlv1.ServiceTargetTLS) targettrust.Snapshot {
		var pem []byte
		if value.Pem != nil {
			pem = []byte(*value.Pem)
		}
		return targettrust.Snapshot{Hostname: value.Hostname, System: value.System, PEM: pem, Digest: value.Digest}
	}
	a, b := snapshot(left), snapshot(right)
	if _, err := a.Verifier(); err != nil {
		return false
	}
	if _, err := b.Verifier(); err != nil {
		return false
	}
	return a.Digest == b.Digest && a.Hostname == b.Hostname && a.System == b.System && string(a.PEM) == string(b.PEM)
}
