package stream

import (
	"context"
	"syscall/js"
)

// signing a full pool can monopolize the host thread while other services
// need WebSocket and fetch callbacks. a Go scheduler yield alone can't run
// those callbacks. return to the host between small batches of proofs.
func yieldOpeningBatch(ctx context.Context, signed int) {
	if signed == 0 || signed%4 != 0 || ctx.Err() != nil {
		return
	}
	done := make(chan struct{})
	wake := js.FuncOf(func(js.Value, []js.Value) any {
		close(done)
		return nil
	})
	defer wake.Release()
	timer := js.Global().Call("setTimeout", wake, 0)
	select {
	case <-done:
	case <-ctx.Done():
		js.Global().Call("clearTimeout", timer)
	}
}
