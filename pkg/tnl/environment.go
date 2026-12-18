package tnl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/connector"
	connectorruntime "github.com/madebyentropy/tnl/internal/connector/runtime"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/publisher/target"
)

// EnvironmentOptions captures one project's service names and expected protocols.
// remote access requires TEAM/PROJECT and a registered key, job handle or workload.
type EnvironmentOptions struct {
	Project   string
	Services  map[string]string
	Directory string // defaults to the current directory
	Binary    string // defaults to tnl on PATH for application-owned remote connections

	// Token defaults to TNL_TOKEN. an explicit workload uses its generated
	// policy instead. Assertion must honor cancellation and return a fresh
	// provider assertion when requested; it is never saved.
	Token                    string `json:"-"`
	Workload                 string
	Assertion                func(context.Context) (string, error) `json:"-"`
	PathSelection            PathSelection
	AllowClassicalControlTLS bool
}

func (EnvironmentOptions) String() string   { return "private tnl environment options" }
func (EnvironmentOptions) GoString() string { return "private tnl environment options" }

// Environment owns connections opened by this application. a GitHub Actions
// job owns its own connections and may lend them to multiple applications.
type Environment struct {
	owner     *connector.Environment
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	clients   map[io.Closer]struct{}
	closeOnce sync.Once
	closeErr  error
}

// OpenEnvironment captures the selection without starting a publisher.
// ctx owns the environment lifetime. call Close to join cleanup.
func OpenEnvironment(ctx context.Context, name string, options EnvironmentOptions) (*Environment, error) {
	lifetime, cancel := context.WithCancel(ctx)
	owner, err := connector.OpenEnvironment(lifetime, name, connector.EnvironmentOptions{
		Project: options.Project, Services: options.Services, Directory: options.Directory,
		Binary: options.Binary, Token: options.Token, Workload: options.Workload, Assertion: options.Assertion,
		PathSelection: pathselection.Mode(options.PathSelection), AllowClassicalControlTLS: options.AllowClassicalControlTLS,
		Local: target.Resolver{},
	})
	if err != nil {
		cancel()
		return nil, err
	}
	e := &Environment{owner: owner, ctx: lifetime, cancel: cancel, clients: make(map[io.Closer]struct{})}
	context.AfterFunc(lifetime, func() { _ = e.Close() })
	return e, nil
}

// ConnectOptions optionally requires an exact live publisher. if missing,
// connection fails without waking compute or choosing another replica.
type ConnectOptions struct {
	Publisher string
}

// Connection holds driver settings, not database credentials. dial Address()
// and use TLS for the protocol's handshake. a nil TLS means the local service
// uses plaintext or the native connector handles visitor TLS for raw TCP.
type Connection struct {
	Protocol    string
	Host        string
	Port        int
	TLS         *tls.Config
	URL         string
	Kubeconfig  string
	KubeContext string
	Publisher   string
	ExpiresAt   time.Time
	TransportID string
	Handoff     *Handoff
}

// Handoff identifies a withdrawal on this transport. a new sequence means
// new work needs a fresh pool. allow existing transactions to finish by DrainUntil.
type Handoff = connectorruntime.Handoff

func (c Connection) Address() string { return net.JoinHostPort(c.Host, strconv.Itoa(c.Port)) }

// Connect prepares a service and returns its current settings. ctx bounds
// preparation only. the environment retains the listener until Close.
func (e *Environment) Connect(ctx context.Context, service string, options ...ConnectOptions) (Connection, error) {
	var publisher string
	switch len(options) {
	case 0:
	case 1:
		publisher = options[0].Publisher
	default:
		return Connection{}, errors.New("supply at most one set of connection options")
	}
	local, remote, err := e.owner.Connect(ctx, service, publisher)
	if err != nil {
		return Connection{}, err
	}
	settings := Connection{
		Protocol: remote.Protocol, Host: remote.Host, Port: remote.Port, URL: remote.URL,
		Kubeconfig: remote.Kubeconfig, KubeContext: remote.Context, Publisher: remote.Publisher,
		ExpiresAt: remote.ExpiresAt, TransportID: remote.TransportID, Handoff: remote.Handoff,
	}
	trust := remote.SSL
	if local != nil {
		settings = Connection{
			Protocol: local.Protocol, Host: local.Host, Port: local.Port, URL: local.URL,
			Kubeconfig: local.Kubeconfig, KubeContext: local.Context, TransportID: local.Binding,
		}
		trust = local.SSL
	}
	if trust != nil {
		if !trust.RejectUnauthorized || trust.ServerName == "" {
			return Connection{}, errors.New("missing verified service hostname")
		}
		settings.TLS = &tls.Config{ServerName: trust.ServerName, MinVersion: tls.VersionTLS12}
		if trust.CA != "" {
			settings.TLS.RootCAs = x509.NewCertPool()
			if !settings.TLS.RootCAs.AppendCertsFromPEM([]byte(trust.CA)) {
				return Connection{}, errors.New("invalid service certificate authority")
			}
		}
	}
	return settings, nil
}

// Close cancels pending preparations and joins application clients before
// stopping the native listeners they use.
func (e *Environment) Close() error {
	e.closeOnce.Do(func() {
		e.cancel()
		e.mu.Lock()
		clients := e.clients
		e.clients = nil
		e.mu.Unlock()
		for client := range clients {
			e.closeErr = errors.Join(e.closeErr, client.Close())
		}
		e.closeErr = errors.Join(e.closeErr, e.owner.Close())
	})
	return e.closeErr
}
