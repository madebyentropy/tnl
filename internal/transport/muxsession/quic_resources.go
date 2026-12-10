package muxsession

import (
	"errors"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// QUICResources bounds one QUIC session. role owners supply the
// application allowance and control layout; this calculation selects no defaults.
// receive bytes is flow-control credit, not preallocated memory.
type QUICResources struct {
	Streams           int
	ControlStreams    int
	ControlUniStreams int
	ReceiveBytes      int64
}

// QUICConfig leaves connection credit for control when all application streams
// stop reading. count both directions of credit before multiplying, including on
// wasm32, and never raise the byte budget to accommodate more streams.
func (r QUICResources) QUICConfig() (*quic.Config, error) {
	if r.Streams <= 0 || r.ControlStreams < 0 || r.ControlUniStreams < 0 || r.ReceiveBytes <= 0 || uint64(r.ReceiveBytes) > quicvarint.Max {
		return nil, errors.New("QUIC session requires positive stream and receive-byte budgets and nonnegative control counts")
	}
	available := r.ReceiveBytes / (2 * (4 << 10))
	streams := int64(r.Streams)
	control, uni := int64(r.ControlStreams), int64(r.ControlUniStreams)
	if streams > available || control > available-streams || uni > available-streams-control {
		return nil, errors.New("QUIC session receive budget must provide at least 8 KiB per application and control stream")
	}
	maximum := uint64(r.ReceiveBytes / (2 * (streams + control + uni)))
	if uni == 0 {
		// quic-go treats zero as its default, not as a disabled allowance.
		uni = -1
	}
	return &quic.Config{
		MaxIncomingStreams: streams + control, MaxIncomingUniStreams: uni,
		InitialStreamReceiveWindow: min(512<<10, maximum), MaxStreamReceiveWindow: maximum,
		InitialConnectionReceiveWindow: uint64(r.ReceiveBytes), MaxConnectionReceiveWindow: uint64(r.ReceiveBytes),
	}, nil
}
