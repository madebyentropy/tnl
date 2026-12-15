package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/ingress"
	ingresspool "github.com/madebyentropy/tnl/internal/naming/ingresspool"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/naming/tcpport"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/controlauth"
	"github.com/madebyentropy/tnl/internal/transport/proxyproto"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	processv1 "github.com/madebyentropy/tnl/pkg/api/control/private/process/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type ingressRuntime struct {
	rtt                *ingressRTTRuntime
	configuredIdentity string
	processRunID       string
	controller         *ingress.Controller
	server             *ingress.Server
	forwarder          *ingress.Forwarder
	recovery           *ingress.RecoveryReporter
	audit              *ingressServiceAudit
}

func (r *ingressRuntime) load() int64 {
	if r.server == nil {
		return 0
	}
	return r.server.Load()
}

// only fully constructed controllers enter the immutable collection snapshot.
// metric callbacks never read the constructor-owned daemon runtime slice.
type ingressLeaseSnapshot struct{ controllers []*ingress.Controller }

func (d *daemon) publishIngressRuntime(runtime *ingressRuntime) {
	d.ingresses = append(d.ingresses, runtime)
	controllers := make([]*ingress.Controller, 0, len(d.ingresses))
	for _, current := range d.ingresses {
		controllers = append(controllers, current.controller)
	}
	d.ingressLeases.Store(&ingressLeaseSnapshot{controllers})
}

type ingressProcessSettings struct {
	configureForwarder   func(*ingress.ForwarderConfig)
	publisherTLS         *tls.Config
	controlEndpoint      string
	controlAddress       string
	enrollmentCredential string
	forwardingCredential string
	ingressID            string
	listen               string
	listener             net.Listener
	runtime              ingressSettings
	expectedPorts        []tcpport.Range
}

func ingressProcessSettingsFrom(cfg daemonconfig.Config) ingressProcessSettings {
	result := ingressProcessSettings{
		controlEndpoint: cfg.PrivateControlEndpoint(), controlAddress: cfg.PrivateControlAddress,
		enrollmentCredential: cfg.EnrollmentCredential,
		forwardingCredential: cfg.ForwardingCredential,
		ingressID:            cfg.IngressID, listen: cfg.IngressListen, runtime: ingressSettingsFrom(cfg),
	}
	if cfg.ServicePortRanges != nil {
		inventory, _ := cfg.ServicePortInventory()
		result.expectedPorts = inventory.Ranges()
	}
	return result
}

func (d *daemon) startIngress(startup, ctx context.Context, settings ingressProcessSettings, metrics *observability.Metrics) error {
	startup, cancelStartup := context.WithTimeout(startup, 30*time.Second)
	defer cancelStartup()
	runID, err := opaqueid.New(opaqueid.IngressRunPrefix)
	if err != nil {
		return err
	}
	registration := ingressRegistration(settings.runtime, settings.ingressID, runID)
	registration.ServicePortRanges = []ingressv1.ServicePortRange{}
	privateClient, ports, err := newIngressControlClient(startup,
		settings.controlEndpoint, settings.enrollmentCredential, d.serviceHTTP, settings.controlAddress, registration,
	)
	if err != nil {
		return fmt.Errorf("read ingress pool ports: %w", err)
	}
	if settings.expectedPorts != nil && !slices.Equal(settings.expectedPorts, ports.Ranges()) {
		return errors.New("explicit ingress service port ranges differ from control's saved pool")
	}
	settings.runtime.servicePortRanges = ports
	listener := settings.listener
	if listener == nil {
		listener, err = listenIngress(settings.listen, settings.runtime.servicePortRanges.Ranges(), settings.runtime.requireProxyHeader)
		if err != nil {
			return fmt.Errorf("listen for public ingress: %w", err)
		}
	}
	if err := d.startIngressRuntime(ctx, settings.runtime, metrics, ingressRuntimeConfig{
		configureForwarder: settings.configureForwarder,
		publisherTLS:       settings.publisherTLS, client: privateClient, ingressID: settings.ingressID, runID: runID, listener: listener, clusterSecret: settings.forwardingCredential,
	}); err != nil {
		_ = listener.Close()
		return err
	}
	return nil
}

type ingressRuntimeControl interface {
	ingress.ControlClient
	ingress.PublicServiceControl
	ingressServiceObservationClient
	GetIngressRTTCertificate(context.Context, ingressv1.IngressID, ingressv1.GetIngressRTTCertificateParams) (ingressv1.IngressRTTCertificate, error)
}

type ingressRuntimeConfig struct {
	configureForwarder func(*ingress.ForwarderConfig)
	publisherTLS       *tls.Config
	client             ingressRuntimeControl
	ingressID          string
	runID              string
	listener           net.Listener
	clusterSecret      string
	configure          func(*ingress.Config)
}

type ingressSettings struct {
	pathSelection                    pathselection.Mode
	peerListen                       string
	peerLimit                        int
	relayConnectionLimit             int
	rttURL                           string
	rttCertificateFile               string
	rttPrivateKeyFile                string
	rttConnections                   int
	rttSourceConnections             int
	region                           string
	clientHelloConnectionLimit       int
	standaloneControlConnectionLimit int
	standaloneRelayConnectionLimit   int
	visitorConnectionLimit           int64
	ingressPoolID                    ingresspool.ID
	requireProxyHeader               bool
	trustedProxyPeers                []netip.Prefix
	leaseRenewalInterval             time.Duration
	controlRetryInterval             time.Duration
	traffic                          ingress.TrafficConfig
	pending                          ingress.PendingConfig
	servicePortRanges                tcpport.Inventory
}

func ingressSettingsFrom(cfg daemonconfig.Config) ingressSettings {
	ports, _ := cfg.ServicePortInventory() // validated before runtime construction.
	pool := cfg.IngressPoolID
	if pool == "" {
		pool = ingresspool.PrimaryID
	}
	peers, _ := proxyproto.TrustedPeers(cfg.IngressTrustedProxies)
	return ingressSettings{
		pathSelection: cfg.PathSelection, peerListen: cfg.IngressPeerListen, peerLimit: cfg.IngressPeerLimit,
		relayConnectionLimit: cfg.IngressRelayConnectionLimit,
		rttURL:               cfg.IngressRTTURL, rttCertificateFile: cfg.IngressTLSCertificateFile, rttPrivateKeyFile: cfg.IngressTLSPrivateKeyFile,
		rttConnections: cfg.IngressRTTConnectionLimit, rttSourceConnections: cfg.IngressRTTSourceConnectionLimit,
		region:                           string(cfg.ServingRegion()),
		clientHelloConnectionLimit:       cfg.ClientHelloConnectionLimit,
		standaloneControlConnectionLimit: cfg.StandaloneControlConnectionLimit,
		standaloneRelayConnectionLimit:   cfg.StandaloneRelayConnectionLimit,
		visitorConnectionLimit:           cfg.VisitorConnectionLimit,
		ingressPoolID:                    pool,
		requireProxyHeader:               cfg.RequireProxyHeader,
		trustedProxyPeers:                peers,
		leaseRenewalInterval:             cfg.LeaseRenewalInterval,
		controlRetryInterval:             cfg.ControlRetryInterval,
		traffic:                          cfg.IngressTraffic(),
		pending:                          cfg.IngressPending(),
		servicePortRanges:                ports,
	}
}

func (d *daemon) startIngressRuntime(
	ctx context.Context,
	settings ingressSettings,
	metrics *observability.Metrics,
	runtimeConfig ingressRuntimeConfig,
) error {
	runtime := &ingressRuntime{}
	if runtimeConfig.client == nil {
		return errors.New("ingress runtime control client is required")
	}
	runtime.audit = &ingressServiceAudit{ctx: ctx, client: runtimeConfig.client, metrics: metrics}
	owned := false
	defer func() {
		if !owned {
			if runtime.rtt != nil {
				_ = runtime.rtt.Close()
			}
			flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = runtime.audit.Close(flush)
			cancel()
			if runtime.server != nil {
				_ = runtime.server.Close()
			}
			if runtime.forwarder != nil {
				_ = runtime.forwarder.Close()
			}
		}
	}()
	runID := runtimeConfig.runID
	if runID == "" {
		var err error
		runID, err = opaqueid.New(opaqueid.IngressRunPrefix)
		if err != nil {
			return fmt.Errorf("create ingress process run ID: %w", err)
		}
	}
	runtime.configuredIdentity, runtime.processRunID = runtimeConfig.ingressID, runID
	registration := ingressRegistration(settings, runtimeConfig.ingressID, runID)
	controller, err := ingress.NewController(ingress.ControllerConfig{
		Report: func(err error) {
			logOperationalError(ctx, "renew ingress lease", failure.ServerControlConnectionFailed, err)
		},
		LeaseEstablished: runtime.audit.bind,
		LeaseExpired: func(lease ingressv1.IngressLease, visitors int64) {
			operatorlog.Line(ctx, "ingress lease expired",
				slog.String("ingress_run_id", runID), slog.Int64("ingress_lease_revision", lease.IngressLeaseRevision),
				slog.Int64("serving_until_ms", lease.ServingUntil.UnixMilli()), slog.Int64("active_visitors", visitors))
		},
		Client:          runtimeConfig.client,
		Registration:    registration,
		RenewalInterval: settings.leaseRenewalInterval, RetryInterval: settings.controlRetryInterval,
		Observer: metrics,
		Load:     runtime.load,
	})
	if err != nil {
		return err
	}
	runtime.controller = controller
	metrics.RegisterIngressLease(func() time.Time {
		deadline := controller.Lease().LeaseExpiresAt
		if snapshot := d.ingressLeases.Load(); snapshot != nil {
			for _, other := range snapshot.controllers {
				deadline = minTime(deadline, other.Lease().LeaseExpiresAt)
			}
		}
		return deadline
	})
	var recovery *ingress.RecoveryReporter
	recovery, err = ingress.NewRecoveryReporter(ctx, controller, settings.controlRetryInterval, func(err error) {
		logOperationalError(ctx, "report ingress recovery", failure.ServerWorkerFailed, err)
	})
	if err != nil {
		return err
	}
	runtime.recovery = recovery
	recovery.SetObserver(metrics)
	forwardingTLS := d.relayClientTLS
	if forwardingTLS == nil {
		forwardingTLS = &tls.Config{MinVersion: tls.VersionTLS13}
	} else {
		forwardingTLS = forwardingTLS.Clone()
		forwardingTLS.MinVersion = tls.VersionTLS13
	}
	routing := ingress.NewServiceRouting()
	defer func() {
		if runtime.server == nil {
			routing.Close()
		}
	}()
	forwarderConfig := ingress.ForwarderConfig{
		PeerState:           routing.PeerState,
		PeerVisitorCapacity: int(settings.visitorConnectionLimit),
		PublisherTLS:        runtimeConfig.publisherTLS,
		PathSelection:       settings.pathSelection, PeerListen: settings.peerListen, PeerLimit: settings.peerLimit,
		RelayConnectionLimit: settings.relayConnectionLimit,
		Context:              ctx,
		TLSConfig:            forwardingTLS, ClusterSecret: runtimeConfig.clusterSecret, Observer: metrics,
		OnSessionClosed: func(relayServiceID, relayID, origin string, cause error) {
			logOperationalError(ctx, "close ingress relay session", failure.ServerConnectionFailed, cause)
		},
	}
	if metrics != nil {
		forwarderConfig.ObserveCapacityRejection = metrics.IncCapacityRejection
	}
	if runtimeConfig.configureForwarder != nil {
		runtimeConfig.configureForwarder(&forwarderConfig)
	}
	forwarder, err := ingress.NewForwarder(forwarderConfig)
	if err != nil {
		return err
	}
	runtime.forwarder = forwarder
	publicCapacity, err := runtimeCapacity("visitor connection", settings.visitorConnectionLimit)
	if err != nil {
		return err
	}
	earlyBudget := operatorlog.NewBudget(1, 8)
	closeBudget := operatorlog.NewBudget(4, 24)
	logCtx := observability.WithMetrics(ctx, metrics)
	ingressConfig := ingress.Config{
		ServiceRouting:     routing,
		SharedPeerDelivery: true,
		AuditSink:          runtime.audit,
		Control:            runtimeConfig.client, Forwarder: forwarder, CurrentLease: controller.Lease,
		IngressPoolID: string(settings.ingressPoolID), ServicePortRanges: settings.servicePortRanges.Ranges(),
		RequireProxyHeader: settings.requireProxyHeader, TrustedProxyPeers: settings.trustedProxyPeers, MaxConnections: publicCapacity,
		Traffic: settings.traffic, Pending: settings.pending,
		MaxClientHelloConnections: settings.clientHelloConnectionLimit,
		MaxControlConnections:     settings.standaloneControlConnectionLimit,
		MaxRelayConnections:       settings.standaloneRelayConnectionLimit,
		Metrics:                   metrics, Observer: metrics,
		OnError: func(err error) {
			var visitor *ingress.VisitorError
			if errors.As(err, &visitor) {
				if suppressed, allowed := closeBudget.Take(logCtx, observability.IngressVisitorClose); allowed {
					d.reportOperationalError(ctx, "serve ingress connection", failure.ServerIngressFailed, err, slog.Int64("suppressed", suppressed))
				}
				return
			}
			d.reportOperationalError(ctx, "serve ingress connection", failure.ServerIngressFailed, err)
		},
		ObserveEarlyClose: func(reason string) {
			metrics.ObserveIngressEarlyClose(reason)
		},
		ObserveEarlyCloseDetail: func(value ingress.EarlyClose) {
			if suppressed, allowed := earlyBudget.Take(logCtx, observability.IngressEarlyClose); allowed {
				operatorlog.Line(ctx, "ingress early close", ingressEarlyCloseFields(runID, value, suppressed)...)
			}
		},
		ObserveVisitorClose: func(diagnostic *ingress.VisitorError) {
			logForwardingClose(logCtx, observability.IngressVisitorClose, closeBudget, diagnostic)
		},
		ObserveRoutingState: func(state ingress.RoutingState) {
			fields := []slog.Attr{slog.String("state", state.State), slog.String("ingress_run_id", runID),
				slog.Int64("ingress_lease_revision", state.LeaseRevision), slog.Int64("snapshot_observed_at_ms", state.ObservedAt.UnixMilli()),
				slog.Int64("snapshot_valid_until_ms", state.ValidUntil.UnixMilli()), slog.Int("active_streams", state.ActiveStreams)}
			if opaqueid.Valid(state.ControlRequestID, opaqueid.RequestPrefix) {
				fields = append(fields, slog.String("control_request_id", state.ControlRequestID))
			}
			operatorlog.Line(ctx, "ingress routing", fields...)
		},
	}
	if recovery != nil {
		ingressConfig.ObserveRecovery = recovery.Observe
	}
	if settings.rttURL != "" {
		runtime.rtt, err = d.newIngressRTT(ctx, settings, runtimeConfig, runID, controller, &ingressConfig)
		if err != nil {
			return err
		}
	}
	if runtimeConfig.configure != nil {
		runtimeConfig.configure(&ingressConfig)
	}
	ingressConfig.AuditSink = runtime.audit
	ingressConfig.Traffic, ingressConfig.Pending, err = daemonconfig.ValidateIngressTraffic(ingressConfig.Traffic, ingressConfig.Pending)
	if err != nil {
		_ = forwarder.Close()
		return err
	}
	server, err := ingress.New(runtimeConfig.listener, ingressConfig)
	if err != nil {
		_ = forwarder.Close()
		return err
	}
	runtime.server = server
	metrics.RegisterIngressPeers(forwarder.PeerSnapshot)
	metrics.RegisterIngressPool(forwarder.PoolSnapshot)
	metrics.RegisterIngressServiceRouting(server.RoutingObservedAt)
	if metrics != nil {
		for resource, limit := range map[string]int64{
			"source_connections":          int64(ingressConfig.Traffic.SourceConnections),
			"source_connection_rate":      int64(ingressConfig.Traffic.SourceRate),
			"process_connection_rate":     int64(ingressConfig.Traffic.ProcessRate),
			"denied_connections":          int64(ingressConfig.Pending.Connections),
			"pending_service_connections": int64(ingressConfig.Pending.ServiceConnections),
			"pending_source_connections":  int64(ingressConfig.Pending.SourceConnections),
		} {
			metrics.SetCapacityLimit(resource, limit)
		}
		if runtime.rtt != nil {
			metrics.SetCapacityLimit("ingress_rtt_connections", int64(settings.rttConnections))
			metrics.SetCapacityLimit("ingress_rtt_source_connections", int64(settings.rttSourceConnections))
		}
	}
	d.publishIngressRuntime(runtime)
	owned = true
	if runtime.rtt != nil {
		runtime.rtt.start(d, ctx, runtimeConfig.client, controller)
	}
	d.start("run ingress control", func() error { return controller.Run(ctx) })
	d.start("refresh service routing", func() error { return server.RefreshServices(ctx) })
	d.start("serve public ingress", server.Serve)
	log.Printf("public ingress listening on %s", runtimeConfig.listener.Addr())
	return nil
}

func ingressRegistration(settings ingressSettings, id, run string) ingressv1.IngressRegistration {
	registration := ingressv1.IngressRegistration{IngressId: id, IngressRunId: run, ProtocolVersion: tunnelv1.Version,
		ConnectionCapacity: settings.visitorConnectionLimit, Https: true, Region: settings.region,
		IngressPoolId: string(settings.ingressPoolID), ServicePortRanges: []ingressv1.ServicePortRange{}}
	for _, port := range settings.servicePortRanges.Ranges() {
		registration.ServicePortRanges = append(registration.ServicePortRanges, ingressv1.ServicePortRange{First: port.First, Last: port.Last})
	}
	return registration
}

func newIngressControlClient(ctx context.Context, endpoint, credential string, base *http.Client, dialAddress string, registration ingressv1.IngressRegistration) (*ingressRuntimeClient, tcpport.Inventory, error) {
	base, err := newPrivateHTTPClient(base, dialAddress)
	if err != nil {
		return nil, tcpport.Inventory{}, err
	}
	base, err = httpclient.WithMiddleware(base, observability.OwnedHTTPMiddleware("private_ingress"))
	if err != nil {
		return nil, tcpport.Inventory{}, err
	}
	client, err := controlauth.New(endpoint, credential, base)
	if err != nil {
		return nil, tcpport.Inventory{}, err
	}
	var request processv1.ProcessEnrollmentRequest
	if err := request.FromIngressProcessEnrollment(processv1.IngressProcessEnrollment{Role: processv1.Ingress, Registration: registration}); err != nil {
		return nil, tcpport.Inventory{}, err
	}
	enrollment, err := client.Enroll(ctx, request)
	if err != nil {
		return nil, tcpport.Inventory{}, err
	}
	ranges := make([]tcpport.Range, len(enrollment.ServicePortRanges))
	for index, port := range enrollment.ServicePortRanges {
		ranges[index] = tcpport.Range{First: port.First, Last: port.Last}
	}
	ports, err := tcpport.NewInventory(ranges)
	if err != nil {
		return nil, tcpport.Inventory{}, err
	}
	generated, err := ingressv1.NewClientWithResponses(endpoint, ingressv1.WithHTTPClient(client))
	if err != nil {
		return nil, tcpport.Inventory{}, err
	}
	control, err := ingress.NewHTTPControlClient(generated)
	if err != nil {
		return nil, tcpport.Inventory{}, err
	}
	return &ingressRuntimeClient{HTTPControlClient: control, generated: generated}, ports, nil
}
