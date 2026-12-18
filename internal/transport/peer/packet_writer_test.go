//go:build tnlquicbatch && !tnlquicfeedback

package peer

import (
	"sync/atomic"

	quic "github.com/quic-go/quic-go"
)

func countTrackedBatches(*quic.Transport, *atomic.Int64) {}
