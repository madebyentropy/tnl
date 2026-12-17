// package stream owns connector service preparation, local listeners and stream use.
package stream

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"time"

	clienttelemetry "github.com/madebyentropy/tnl/internal/client/telemetry"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/policy/serviceendpoint"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	telemetryv1 "github.com/madebyentropy/tnl/pkg/api/integrations/telemetry/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

var ErrServiceConnection = errors.New("service: authenticated connection is unavailable")

// selection can spend a minute waiting for a cold publisher. leave the
// normal thirty seconds for peer preparation, bounded by the caller.
const connectorSetupTimeout = time.Minute + 30*time.Second

// CleanupError distinguishes a failed resource close from the operation that
// stopped the connector. callers retain both through normal error unwrapping.
type CleanupError struct{ Err error }

func (e *CleanupError) Error() string { return "connector cleanup: " + e.Err.Error() }
func (e *CleanupError) Unwrap() error { return e.Err }

// Signer binds one tagged subject to its enrolled key. signing is preparation
// work; neither local application arrival nor a copied application stream signs.
type Signer struct {
	Subject   tunnelv1.VisitorSubject
	PublicKey []byte
	Sign      func([]byte) ([]byte, error) `json:"-"`
}

func (Signer) String() string   { return "private connector signer" }
func (Signer) GoString() string { return "private connector signer" }

// Run is control's selected publisher and approved visitor TLS identity. target
// trust stays at the publisher; a selection alone does not admit a stream.
type Run struct {
	// pinned selections may finish admitted streams but cannot hand off.
	Pinned                  bool
	ServiceID, ServiceRunID string
	RunNumber               uint64
	ValidUntil              time.Time
	Protocol                string
	TrustRevision           int64
	Endpoint                *controlv1.ServiceEndpoint
	ServiceTLS              *tls.Config `json:"-"`
	PairReady               *controlv1.ConnectorPeerPairReady
}

func (Run) String() string   { return "selected service run" }
func (Run) GoString() string { return "selected service run" }

type Control interface {
	ConnectorSigner(context.Context, string) (Signer, error)
	ResolveService(context.Context, string) (Run, error)
	PrepareConnectorPeerPair(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPair, error)
	RenewConnectorPeerPair(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error)
	RebindConnectorPeerPair(context.Context, string, string, controlv1.ConnectorPeerPairRebindRequest) (controlv1.ConnectorPeerPairRebindState, error)
	RetireConnectorPeerPair(context.Context, string, string, controlv1.ConnectorPeerPairRetireRequest) (controlv1.ConnectorPeerPairRetirement, error)
	VisitorPermission(context.Context, string) (controlv1.VisitorTokenResponse, error)
	Close(context.Context) error
}

type Telemetry interface {
	BeginScope(telemetryv1.TransportReportRole) *clienttelemetry.Scope
}

type Config struct {
	Telemetry                       Telemetry
	ControlURL                      string
	telemetry                       *clienttelemetry.Scope
	Control                         Control
	ServiceID, IdentityID, Protocol string
	// PublisherIdentityID pins this connection to one resolved publisher.
	// losing it never causes another publisher to be selected.
	PublisherIdentityID       string
	TrustRevision             int64
	Ready                     func() error
	ObserveWithdrawal         func(time.Time)
	TransportTLS              *tls.Config
	MaxConnections            int
	Resources                 tunnel.ConnectorResources
	PathSelection             pathselection.Mode
	Endpoint                  *controlv1.ServiceEndpoint
	ServiceTLS                *tls.Config            `json:"-"`
	CleanupContext            func() context.Context `json:"-"`
	cleanup                   *connectorCleanup
	RelayQUIC, RelayWebSocket muxsession.Connector
	// WebSocketOnly disables outer QUIC and direct UDP before opening sockets.
	WebSocketOnly bool
	Connectivity  peer.ConnectivityOptions
	// PeerSocket is borrowed by qualification; the default connection owns one.
	PeerSocket *peer.Socket
}

func (Config) String() string   { return "private connector configuration" }
func (Config) GoString() string { return "private connector configuration" }

// Serve prepares both relay carriers, the publisher's actual inner QUIC session
// and signed openings before advertising local readiness. switching to the warm
// sibling changes packet delivery, never an application stream or its target.
func Serve(ctx context.Context, listener net.Listener, config Config) error {
	if listener == nil {
		return ErrServiceConnection
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
		return ErrServiceConnection
	}
	if err := validateConfig(&config); err != nil {
		return err
	}
	return serveConnections(ctx, config, func(ctx context.Context, forward func(context.Context, net.Conn) error) error {
		return serveLoopback(ctx, listener, config.MaxConnections, config.Ready, func(ctx context.Context, local net.Conn) { _ = forward(ctx, local) })
	})
}

// Stream owns exactly one stdio application stream, including both copy
// directions. a failed admitted stream is never retried on another carrier.
func Stream(ctx context.Context, local net.Conn, config Config) error {
	if local == nil || config.Protocol != "tcp" {
		return ErrServiceConnection
	}
	return newStdioOperation(ctx, local).serve(config)
}

type connectionConsumer func(context.Context, func(context.Context, net.Conn) error) error

func serveConnections(ctx context.Context, config Config, consume connectionConsumer) (result error) {
	startup, finish := observability.ClientOperation(ctx, "connector.startup")
	defer func() { finish(result) }()
	if err := validateConfig(&config); err != nil {
		return err
	}
	config.cleanup = newConnectorCleanup(ctx, config.CleanupContext)
	var peers *peerSet
	defer func() {
		if peers != nil {
			operation, cleanup := peers.close(config)
			result = errors.Join(result, operation)
			if cleanup != nil {
				result = errors.Join(result, &CleanupError{Err: cleanup})
			}
			return
		}
		defer config.cleanup.close()
		err := config.Control.Close(config.cleanup.context())
		if err != nil {
			result = errors.Join(result, &CleanupError{Err: err})
		}
	}()
	setup, stop := context.WithTimeout(startup, connectorSetupTimeout)
	defer stop()
	signer, err := config.Control.ConnectorSigner(setup, config.IdentityID)
	if err != nil {
		return err
	}
	if signer.Subject.Validate() != nil || signer.Subject.IdentityID != config.IdentityID || !signer.Subject.ValidSigningPublicKey(signer.PublicKey) || signer.Sign == nil {
		return ErrServiceConnection
	}
	p, err := prepareConnectorConnection(ctx, setup, config, signer)
	if err != nil {
		return err
	}
	peers = newPeerSet(ctx, p, config)
	finish(nil)
	err = consume(peers.ctx, peers.Forward)
	cause := context.Cause(peers.ctx)
	if MetadataReloadOnly(cause) {
		// this owner supplied the exact stop observed by its consumer. omit
		// the derived generic failure only for that clean retirement; an
		// independent operation or unowned cancellation remains a failure.
		if err == nil || MetadataReloadOnly(err) && failure.Only(err, cause) {
			return errors.Join(cause, err)
		}
		return errors.Join(ErrServiceConnection, cause, err)
	}
	if ctx.Err() != nil {
		if context.Cause(ctx) == context.Canceled {
			return err // the consumer already joins its owned work and classifies its stop.
		}
		return errors.Join(context.Cause(ctx), err)
	}
	if peers.ctx.Err() != nil {
		// retain the established connection's retirement boundary regardless of
		// which authority or transport worker ends it first, plus its exact cause.
		return errors.Join(ErrServiceConnection, cause, err)
	}
	return err
}

func validateConfig(config *Config) error {
	if config.PublisherIdentityID != "" && !opaqueid.Valid(config.PublisherIdentityID, opaqueid.PublisherIdentityPrefix) {
		return ErrServiceConnection
	}
	var err error
	config.PathSelection, err = pathselection.Resolve(config.PathSelection, "", "")
	if err != nil {
		return err
	}
	if config.Control == nil || !opaqueid.Valid(config.ServiceID, opaqueid.ServicePrefix) || config.IdentityID != "" && !opaqueid.Valid(config.IdentityID, opaqueid.IdentityPrefix) || !validProtocol(config.Protocol) || config.TrustRevision < 1 || config.Endpoint == nil || !serviceendpoint.Valid(config.Protocol, config.Endpoint.Hostname, config.Endpoint.Port, config.Endpoint.Public) {
		return ErrServiceConnection
	}
	if config.TransportTLS != nil && config.TransportTLS.InsecureSkipVerify || config.ServiceTLS == nil || config.ServiceTLS.InsecureSkipVerify || len(config.ServiceTLS.Certificates) != 0 || config.ServiceTLS.GetClientCertificate != nil {
		return ErrServiceConnection
	}
	return config.resolveResources(os.LookupEnv)
}

func (config *Config) resolveResources(lookup func(string) (string, bool)) error {
	if config.MaxConnections < 0 {
		return ErrServiceConnection
	}
	if config.Resources.Streams == 0 && config.MaxConnections > 0 {
		config.Resources.Streams = config.MaxConnections
	}
	var err error
	config.Resources, err = config.Resources.Resolve(lookup, "TNL_CONNECTOR")
	if err != nil {
		return err
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = config.Resources.Streams
	}
	if config.MaxConnections > config.Resources.Streams {
		return ErrServiceConnection
	}
	return nil
}

func validProtocol(protocol string) bool {
	return protocol == "http" || protocol == "tcp" || protocol == "mysql" || protocol == "postgres" || protocol == "kubernetes"
}

func sameEndpoint(left, right *controlv1.ServiceEndpoint) bool {
	if left == nil || right == nil {
		return left == right
	}
	return left.Hostname == right.Hostname
}
