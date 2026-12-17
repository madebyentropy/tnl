//go:build js && wasm && !tnlconnector

package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"strings"
	"sync"
	"syscall/js"
	"time"

	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type appPublisherOptions struct {
	ControlURL    string             `json:"control_url"`
	Project       string             `json:"project"`
	Environment   string             `json:"environment"`
	Reference     string             `json:"reference"`
	PathSelection pathselection.Mode `json:"path_selection,omitempty"`
}

type publisherSession struct {
	pathSelection pathselection.Mode
	ctx           context.Context
	cancel        context.CancelFunc
	unwatch       func()
	server        string
	apps          *deployment.AppPublisher
	methods       methodSet
	mu            sync.Mutex
	stopped       bool
	work          sync.WaitGroup
	once          sync.Once
	done          chan struct{}
	err           error
}

func (p *publisherSession) begin() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || p.ctx.Err() != nil {
		return false
	}
	p.work.Add(1)
	return true
}

func (p *publisherSession) stop() {
	p.mu.Lock()
	p.stopped = true
	p.cancel()
	p.mu.Unlock()
	p.work.Wait()
}

func (p *publisherSession) close() error {
	p.once.Do(func() {
		p.stop()
		p.unwatch()
		<-p.done
		p.methods.retire()
		runtimeMu.Lock()
		delete(runtimeResources, p)
		runtimeMu.Unlock()
	})
	return p.err
}

func (p *publisherSession) handle(closed js.Value) (js.Value, error) {
	runtimeMu.Lock()
	defer runtimeMu.Unlock()
	if runtimeClosed || len(runtimeResources) >= 32 {
		return js.Undefined(), errCapacity
	}
	handle := js.Global().Get("Object").New()
	handle.Set("publisherIdentityID", p.apps.PublisherID)
	handle.Set("environmentID", p.apps.EnvironmentID)
	handle.Set("controlUrl", p.server)
	handle.Set("closed", closed)
	bind(handle, "publish", &p.methods, func(args []js.Value) (any, error) {
		if len(args) != 2 || args[0].Type() != js.TypeString || args[1].Type() != js.TypeObject || args[1].IsNull() {
			return nil, errArguments
		}
		return startPublisherUsing(args[0].String(), args[1], p)
	})
	bind(handle, "close", &p.methods, func(args []js.Value) (any, error) {
		if len(args) != 0 {
			return nil, errArguments
		}
		return nil, p.close()
	})
	runtimeResources[p] = struct{}{}
	return handle, nil
}

// the host receives a signed public registration, never the process key.
// each renewal needs a new signature from the paired installation.
func appEvidence(authorize js.Value) deployment.Evidence {
	return func(ctx context.Context, _ string, request controlv1.IntegrationPublisherRequest, _ time.Time) (controlv1.IntegrationEvidence, error) {
		var empty controlv1.IntegrationEvidence
		data, err := json.Marshal(request)
		if err != nil || request.App == nil || request.ActivationId != "" {
			return empty, errArguments
		}
		var abort js.Value
		pending, err := publisherJS(func() js.Value {
			abort = js.Global().Get("AbortController").New()
			return authorize.Invoke(string(data), abort.Get("signal"))
		})
		if err != nil {
			return empty, err
		}
		value, err := publisherAwait(ctx, pending, func() {
			_, _ = publisherJS(func() js.Value { return abort.Call("abort") })
		})
		if err != nil {
			return empty, err
		}
		if value.Type() != js.TypeString {
			return empty, integrationproof.ErrProof
		}
		reply := value.String()
		if len(reply) > 16<<10 || json.Unmarshal([]byte(reply), &request.Evidence, json.RejectUnknownMembers(true)) != nil ||
			request.Evidence.Aws != nil || request.Evidence.HostKey == "" || request.Evidence.HostAssertion == "" {
			return empty, integrationproof.ErrProof
		}
		return request.Evidence, nil
	}
}

func openAppPublisher(encoded string, host js.Value) (_ js.Value, result error) {
	var options appPublisherOptions
	if len(encoded) > 4096 || json.Unmarshal([]byte(encoded), &options, json.RejectUnknownMembers(true)) != nil ||
		!strings.HasPrefix(options.ControlURL, "https://") {
		return js.Undefined(), errArguments
	}
	mode, err := pathselection.Resolve(options.PathSelection, "", "")
	if err != nil {
		return js.Undefined(), errArguments
	}
	fetch, authorize := bridgeGet(host, "controlFetch"), bridgeGet(host, "authorize")
	if fetch.Type() != js.TypeFunction || authorize.Type() != js.TypeFunction {
		return js.Undefined(), errArguments
	}
	store, err := newPublisherHostStore(bridgeGet(host, "storage"), options.ControlURL)
	if err != nil {
		return js.Undefined(), err
	}
	client := &http.Client{Transport: &fetchTransport{fetch: fetch}}
	control, err := clientcontrol.New(options.ControlURL, client, "")
	if err != nil || control.ControlURL() != options.ControlURL {
		return js.Undefined(), errArguments
	}
	authority, err := clientauthority.New(options.ControlURL, client, "")
	if err != nil {
		return js.Undefined(), err
	}
	// NewShared hashes origin, team, assignment and plan into each record
	// name. keep these records separate from older per-publisher storage.
	files := &publisherHostFiles{host: store.host, scope: `{"assignment_certificates":1}`}
	process := deployment.IntegrationProcess{
		Control: control, Authority: authority, Reference: options.Reference, Evidence: appEvidence(authorize),
		Certificates: certificatestore.FileRecords{Files: files},
	}
	signal := bridgeGet(host, "signal")
	ctx, cancel := context.WithCancel(runtimeContext)
	unwatch, err := publisherSignal(signal, cancel)
	if err != nil {
		cancel()
		return js.Undefined(), err
	}
	ready := make(chan *deployment.AppPublisher)
	closed := newPublisherDeferred()
	owner := &publisherSession{ctx: ctx, cancel: cancel, unwatch: unwatch, server: options.ControlURL, pathSelection: mode,
		done: make(chan struct{})}
	go func() {
		owner.err = process.ServeApps(ctx, options.Project, options.Environment, func(lifetime context.Context, apps *deployment.AppPublisher) error {
			select {
			case ready <- apps:
				<-lifetime.Done()
			case <-lifetime.Done():
			}
			// join every worker before the shared runtime clears the key.
			owner.stop()
			return nil
		})
		closed.finish(owner.err)
		close(owner.done)
	}()
	defer func() {
		if result != nil {
			joined := owner.close()
			if joined != nil && !errors.Is(result, joined) {
				result = errors.Join(result, joined)
			}
			result = operationError(ctx, result)
		}
	}()
	select {
	case apps := <-ready:
		owner.apps = apps
		return owner.handle(closed.value)
	case <-owner.done:
		if owner.err != nil {
			return js.Undefined(), owner.err
		}
		return js.Undefined(), context.Canceled
	case <-ctx.Done():
		return js.Undefined(), ctx.Err()
	case <-time.After(30 * time.Second):
		return js.Undefined(), context.DeadlineExceeded
	}
}
