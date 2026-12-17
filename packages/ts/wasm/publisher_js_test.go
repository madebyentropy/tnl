//go:build js && wasm && !tnlconnector

package main

import (
	"context"
	"syscall/js"
	"testing"
)

func TestPublisherSignalRemainsAttachedUntilCleanup(t *testing.T) {
	abort := js.Global().Get("AbortController").New()
	ctx, cancel := context.WithCancel(t.Context())
	stop, err := publisherSignal(abort.Get("signal"), cancel)
	if err != nil {
		t.Fatal(err)
	}
	abort.Call("abort")
	select {
	case <-ctx.Done():
	default:
		t.Fatal("publisher did not receive host cancellation")
	}
	stop()
}
