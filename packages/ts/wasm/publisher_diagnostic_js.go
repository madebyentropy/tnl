//go:build js && wasm && !tnlconnector

package main

import (
	json "encoding/json/v2"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall/js"
	"time"

	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
)

var publicationFailureSequence atomic.Uint64

type publicationFailure struct {
	cause error
	id    string
}

func (*publicationFailure) Error() string      { return "publication operation failed" }
func (*publicationFailure) Code() string       { return "publisher.operation_failed" }
func (e *publicationFailure) Unwrap() error    { return e.cause }
func (e *publicationFailure) GoString() string { return e.Error() }

func retainPublicationFailure(err error) error {
	if err == nil {
		return nil
	}
	return &publicationFailure{cause: err, id: "publication-" + strconv.FormatUint(publicationFailureSequence.Add(1), 10)}
}

func publisherDiagnosticObserver(host js.Value) func(publisherservice.Diagnostic) {
	callback := publisherGet(host, "diagnostic")
	if callback.Type() != js.TypeFunction {
		return nil
	}
	started := time.Now()
	var mu sync.Mutex
	var sequence uint64
	var runID string
	return func(value publisherservice.Diagnostic) {
		mu.Lock()
		defer mu.Unlock()
		sequence++
		value.Sequence = sequence
		if value.RunID != "" {
			runID = value.RunID
		} else {
			value.RunID = runID
		}
		if value.AtUnixMS == 0 {
			value.AtUnixMS = time.Now().UnixMilli()
			value.ElapsedMS = time.Since(started).Milliseconds()
		}
		if value.Phase == "completed" {
			value.Phase = "run_joined"
		}
		wire, err := json.Marshal(value)
		if err != nil || len(wire) > 4096 {
			return
		}
		_, _ = publisherJS(func() js.Value { callback.Invoke(string(wire)); return js.Undefined() })
	}
}

func publisherHostDiagnostic(observe func(publisherservice.Diagnostic), phase string, pending bool, cause error) {
	if observe == nil {
		return
	}
	result := operatorlog.CauseClass(cause)
	if pending {
		result = "pending"
	}
	observe(publisherservice.Diagnostic{Kind: "lifecycle", Phase: phase, Result: result, NativeCode: operatorlog.NativeCode(cause)})
}

func setPublicationFailure(value js.Value, err error) {
	var original *publicationFailure
	if !errors.As(err, &original) {
		return
	}
	// the bridge carries only authored classifications, never an Error() string.
	diagnostic := js.Global().Get("Object").New()
	diagnostic.Set("result", operatorlog.CauseClass(original.cause))
	if code := operatorlog.NativeCode(original.cause); code != "" {
		diagnostic.Set("nativeCode", code)
	}
	value.Set("diagnostic", diagnostic)
	value.Set("failureID", original.id)
}
