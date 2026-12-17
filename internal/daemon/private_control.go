package daemon

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/madebyentropy/tnl/internal/control/activation"
	controlingress "github.com/madebyentropy/tnl/internal/control/api/private/ingress"
	controlprocess "github.com/madebyentropy/tnl/internal/control/api/private/process"
	controlrelay "github.com/madebyentropy/tnl/internal/control/api/private/relay"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
	serverhttp "github.com/madebyentropy/tnl/internal/serverhttp"
)

type privateControlSettings struct {
	ingressLeaseDuration  time.Duration
	relayLeaseDuration    time.Duration
	listen                string
	processEnrollmentFile string
	listener              net.Listener
}

func privateControlSettingsFrom(cfg daemonconfig.Config) privateControlSettings {
	return privateControlSettings{
		ingressLeaseDuration:  cfg.IngressLeaseDuration,
		relayLeaseDuration:    cfg.RelayLeaseDuration,
		listen:                cfg.PrivateControlListen,
		processEnrollmentFile: cfg.ProcessEnrollmentFile,
	}
}

func (d *daemon) startPrivateControlAPIs(_ context.Context, settings privateControlSettings, metrics *observability.Metrics) error {
	data, err := os.ReadFile(settings.processEnrollmentFile)
	if err != nil {
		return failure.Wrap("read process enrollment keys", failure.ServerConfigInvalid, err)
	}
	processes, err := controlprocess.Parse(data)
	clear(data)
	if err != nil {
		return err
	}
	ingressHandler, err := controlingress.NewHandler(controlingress.Config{
		Store: d.database, Processes: processes, LeaseDuration: settings.ingressLeaseDuration,
		DispatchMicroVM: activation.New(d.database).Dispatch, AcceptingNewWork: func() bool { return !d.draining.Load() },
	})
	if err != nil {
		return err
	}
	relayHandler, err := controlrelay.NewHandler(controlrelay.Config{
		Store: d.database, Processes: processes,
		LeaseDuration: settings.relayLeaseDuration,
	})
	if err != nil {
		return err
	}
	processHandler, err := controlprocess.NewHandler(processes, d.database, nil)
	if err != nil {
		return err
	}
	handler := privateControlHandler(ingressHandler, relayHandler, processHandler, metrics)
	listener := settings.listener
	if listener == nil {
		listener, err = net.Listen("tcp", settings.listen)
		if err != nil {
			return fmt.Errorf("listen for private control API: %w", err)
		}
	}
	d.privateControlListener = listener
	d.privateControlServer = privateControlHTTPServer(handler, d.controlTLS)
	d.start("serve private control API", func() error { return serveTLS(d.privateControlServer, listener) })
	log.Printf("private control API listening on %s", listener.Addr())
	return nil
}

// private control owns its TLS policy. deployment proxies using the shared HTTP
// server mechanics retain their separately configured public TLS policy.
func privateControlHTTPServer(handler http.Handler, config *tls.Config) *http.Server {
	if config != nil {
		config = tlspolicy.RequirePostQuantum(config)
	}
	return controlHTTPServer(handler, config)
}

type privateAPIHandler interface {
	http.Handler
	MatchedPattern(*http.Request) string
}

func privateControlHandler(ingressHandler, relayHandler, processHandler privateAPIHandler, metrics *observability.Metrics) http.Handler {
	ingressObserved := metrics.APIRequests("private_ingress", ingressHandler)
	relayObserved := metrics.APIRequests("private_relay", relayHandler)
	processObserved := metrics.APIRequests("private_process", processHandler)
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Cache-Control", "no-store")
		switch {
		case matchedAPIPattern(request, processHandler.MatchedPattern) != "":
			request.Pattern = processHandler.MatchedPattern(request)
			processObserved.ServeHTTP(response, request)
		case matchedAPIPattern(request, ingressHandler.MatchedPattern) != "":
			request.Pattern = ingressHandler.MatchedPattern(request)
			ingressObserved.ServeHTTP(response, request)
		case matchedAPIPattern(request, relayHandler.MatchedPattern) != "":
			request.Pattern = relayHandler.MatchedPattern(request)
			relayObserved.ServeHTTP(response, request)
		default:
			serverhttp.WriteProblem(response, http.StatusNotFound, "not_found", "Private control endpoint not found", "")
		}
	})
}
