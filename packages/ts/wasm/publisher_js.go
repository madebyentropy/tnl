//go:build js && wasm && !tnlconnector

package main

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"strconv"
	"sync"
	"syscall/js"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	publisherdeployment "github.com/madebyentropy/tnl/internal/publisher/deployment"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type publisherOptions struct {
	Resources publisherservice.ResourceLimits `json:"resources,omitempty"`
	Service   string                          `json:"service"`
}

func registerPublisher(api js.Value) {
	var functions methodSet
	bind(api, "openPublisher", &functions, func(args []js.Value) (any, error) {
		if len(args) != 2 || args[0].Type() != js.TypeString || args[1].Type() != js.TypeObject || args[1].IsNull() {
			return nil, errArguments
		}
		return openAppPublisher(args[0].String(), args[1])
	})
}

type publisherDeferred struct {
	value, resolve, reject js.Value
	once                   sync.Once
}

func newPublisherDeferred() *publisherDeferred {
	deferred := &publisherDeferred{}
	executor := js.FuncOf(func(_ js.Value, args []js.Value) any {
		deferred.resolve, deferred.reject = args[0], args[1]
		return nil
	})
	deferred.value = js.Global().Get("Promise").New(executor)
	executor.Release()
	// a run can fail immediately after returning its handle. observing this
	// original promise later still rejects, without an unhandled host rejection.
	deferred.value.Call("catch", js.Global().Get("String"))
	return deferred
}

func (d *publisherDeferred) finish(err error) {
	d.once.Do(func() {
		if err == nil {
			d.resolve.Invoke(js.Undefined())
		} else {
			// lifecycle diagnostics can include request-specific facts. do not
			// export them across the host boundary with a signing credential.
			d.reject.Invoke(safeError(err))
		}
	})
}

type publisherOwner struct {
	cancel   context.CancelFunc
	done     chan struct{}
	err      error
	methods  methodSet
	mu       sync.Mutex
	until    time.Time
	limit    time.Time
	joinStop func()
}

func newPublisherOwner(ctx context.Context, cancel context.CancelFunc) *publisherOwner {
	p := &publisherOwner{cancel: cancel, done: make(chan struct{})}
	p.limit, _ = ctx.Deadline()
	captured := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(captured)
		p.deadline()
	})
	p.joinStop = sync.OnceFunc(func() {
		if !stop() {
			<-captured
		}
	})
	return p
}

// the first stop fixes one budget for drain and exact-run closure.
func (p *publisherOwner) deadline() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.until.IsZero() {
		p.until = time.Now().Add(10 * time.Second)
		if !p.limit.IsZero() && p.limit.Before(p.until) {
			p.until = p.limit
		}
	}
	return p.until
}

func (p *publisherOwner) stop() {
	p.deadline()
	p.cancel()
}

func (p *publisherOwner) close() error {
	p.stop()
	<-p.done
	return p.err
}

func (session *publisherSession) publish(encoded string, host js.Value) (_ js.Value, result error) {
	if !session.begin() {
		return js.Undefined(), errArguments
	}
	transferred := false
	defer func() {
		if !transferred {
			session.work.Done()
		}
	}()
	var options publisherOptions
	if len(encoded) > 64<<10 || json.Unmarshal([]byte(encoded), &options, json.RejectUnknownMembers(true)) != nil || options.Service == "" {
		return js.Undefined(), errArguments
	}
	resources, resourceErr := options.Resources.Resolve(nil)
	if resourceErr != nil {
		return js.Undefined(), errArguments
	}
	relayStreams, resourceErr := resources.RelayStreamCapacity()
	if resourceErr != nil {
		return js.Undefined(), errArguments
	}
	certificateSource, err := publisherCertificateSource(host)
	if err != nil {
		return js.Undefined(), err
	}
	handler, err := newPublisherFetchHandler(publisherGet(host, "fetch"))
	if err != nil {
		return js.Undefined(), err
	}
	ctx, cancel := context.WithCancel(session.ctx)
	owner := newPublisherOwner(ctx, cancel)
	stopHandler := handler.bindStop(ctx)
	unwatch := func() {}
	defer func() {
		if !transferred {
			owner.stop()
			unwatch()
			stopHandler()
			result = errors.Join(result, handler.Close())
			result = operationError(ctx, result)
			owner.joinStop()
		}
	}()
	watch, err := publisherSignal(publisherGet(host, "signal"), owner.stop)
	if err != nil {
		return js.Undefined(), err
	}
	unwatch = watch
	prepared, err := session.apps.PrepareHandler(ctx, options.Service, handler)
	if err != nil {
		return js.Undefined(), err
	}
	if err := context.Cause(ctx); err != nil {
		return js.Undefined(), errors.Join(err, publisherCleanup(ctx, prepared, owner.deadline()))
	}
	runtimeMu.Lock()
	if runtimeClosed || len(runtimeResources) >= 32 {
		runtimeMu.Unlock()
		return js.Undefined(), errors.Join(errCapacity, publisherCleanup(ctx, prepared, owner.deadline()))
	}
	runtimeResources[owner] = struct{}{}
	runtimeWork.Add(1)
	runtimeMu.Unlock()
	ready, closed := newPublisherDeferred(), newPublisherDeferred()
	prepared.Config.ShutdownDeadline = owner.deadline
	prepared.Config.Resources = resources
	prepared.Config.PathSelection = session.pathSelection
	prepared.Config.SuppliedCertificate = certificateSource
	certificateExport := new(publisherservice.CertificateExport)
	prepared.Config.CertificateExport = certificateExport
	prepared.Config.WebSocketOnly = true
	observeDiagnostic := publisherDiagnosticObserver(host)
	prepared.Config.ObserveDiagnostic = observeDiagnostic
	// the host owns relay TLS; native TLS options cannot cross this boundary.
	prepared.Config.RelayWebSocket = muxsession.WebSocketConnector{Config: muxsession.WebSocketConfig{MaxIncomingStreams: relayStreams}}
	prepared.Config.Ready = func() error { ready.finish(nil); return nil }
	handle := js.Global().Get("Object").New()
	handle.Set("public", prepared.Service.Endpoint.Public)
	if prepared.Service.Endpoint.Public {
		handle.Set("url", "https://"+prepared.Service.Endpoint.Hostname)
	}
	prepared.Config.Prepared = func(run controlv1.ServiceRunPreparation) error {
		reference := js.Global().Get("Object").New()
		reference.Set("serviceID", run.ServiceId)
		reference.Set("serviceRunID", run.ServiceRunId)
		reference.Set("runNumber", strconv.FormatInt(run.RunNumber, 10))
		handle.Set("run", js.Global().Get("Object").Call("freeze", reference))
		if run.RunHostname != nil {
			handle.Set("publisherURL", "https://"+*run.RunHostname)
		}
		return nil
	}
	handle.Set("ready", ready.value)
	handle.Set("closed", closed.value)
	bind(handle, "exportCertificate", &owner.methods, func(args []js.Value) (any, error) {
		if len(args) != 0 {
			return nil, errArguments
		}
		snapshot, err := certificateExport.Snapshot(ctx)
		if err != nil {
			return nil, err
		}
		defer clear(snapshot.PrivateKeyPEM)
		return map[string]any{
			"certificate": map[string]any{
				"certificatePEM": string(snapshot.CertificatePEM),
				"privateKeyPEM":  string(snapshot.PrivateKeyPEM),
			},
			"expiresAt": float64(snapshot.ExpiresAt.UnixMilli()),
		}, nil
	})
	bind(handle, "close", &owner.methods, func(args []js.Value) (any, error) {
		if len(args) != 0 {
			return nil, errArguments
		}
		return nil, owner.close()
	})
	transferred = true
	go func() {
		defer runtimeWork.Done()
		defer session.work.Done()
		fenced := make(chan struct{})
		stopFence := context.AfterFunc(prepared.Authority, func() {
			defer close(fenced)
			owner.stop()
		})
		_, err := publisherWork(func() (js.Value, error) {
			if prepared.Authority.Err() != nil {
				return js.Undefined(), publisherdeployment.ErrAssignment
			}
			return js.Undefined(), publisherservice.Publish(ctx, prepared.Config)
		})
		if !stopFence() {
			<-fenced
			err = errors.Join(err, publisherdeployment.ErrAssignment)
		}
		if ctx.Err() == context.Canceled && failure.Only(err, context.Canceled) {
			err = nil
		}
		// service.Publish owns and joins its run, including visitor handlers.
		// the host adapter independently fences any late handler invocation.
		publisherHostDiagnostic(observeDiagnostic, "handler_cleanup", true, nil)
		handlerErr := handler.Close()
		publisherHostDiagnostic(observeDiagnostic, "handler_cleanup", false, handlerErr)
		publisherHostDiagnostic(observeDiagnostic, "allocation_cleanup", true, nil)
		allocationErr := publisherCleanup(ctx, prepared, owner.deadline())
		publisherHostDiagnostic(observeDiagnostic, "allocation_cleanup", false, allocationErr)
		reportFixturePublisherExit(prepared.Service.Endpoint.Public, ctx.Err() != nil, err, handlerErr, allocationErr)
		err = retainPublicationFailure(errors.Join(err, handlerErr, allocationErr))
		publisherHostDiagnostic(observeDiagnostic, "closed", false, err)
		unwatch()
		stopHandler()
		owner.stop()
		owner.joinStop()
		owner.err = err
		owner.methods.retire()
		runtimeMu.Lock()
		delete(runtimeResources, owner)
		runtimeMu.Unlock()
		ready.finish(errors.Join(err, errors.New("publisher stopped before readiness")))
		closed.finish(err)
		close(owner.done)
	}()
	return handle, nil
}

func publisherCleanup(ctx context.Context, prepared publisherdeployment.AppService, until time.Time) error {
	cleanup, cancel := context.WithDeadline(context.WithoutCancel(ctx), until)
	defer cancel()
	return prepared.Release(cleanup)
}

func publisherSignal(signal js.Value, cancel context.CancelFunc) (func(), error) {
	if signal.IsNull() || signal.IsUndefined() {
		return func() {}, nil
	}
	if !signal.InstanceOf(js.Global().Get("AbortSignal")) {
		return nil, errPublisherHost
	}
	// use the standard signal's operations, not replaceable own getters or
	// methods that can throw after installing a live go callback.
	prototype := js.Global().Get("AbortSignal").Get("prototype")
	aborted := js.Global().Get("Object").Call("getOwnPropertyDescriptor", prototype, "aborted").Get("get")
	target := js.Global().Get("EventTarget").Get("prototype")
	add, remove := publisherGet(target, "addEventListener"), publisherGet(target, "removeEventListener")
	if _, err := publisherJS(func() js.Value { return aborted.Call("call", signal) }); err != nil {
		return nil, err
	}
	listener := js.FuncOf(func(js.Value, []js.Value) any { cancel(); return nil })
	_, err := publisherJS(func() js.Value {
		add.Call("call", signal, "abort", listener)
		if aborted.Call("call", signal).Bool() {
			cancel()
		}
		return js.Undefined()
	})
	if err != nil {
		_, _ = publisherJS(func() js.Value { return remove.Call("call", signal, "abort", listener) })
		listener.Release()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			remove.Call("call", signal, "abort", listener)
			listener.Release()
		})
	}, nil
}
