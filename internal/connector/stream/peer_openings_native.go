//go:build !js

package stream

import "context"

// native network progress does not depend on returning to a host event loop.
func yieldOpeningBatch(context.Context, int) {}
