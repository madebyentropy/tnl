package tunnel

import (
	"fmt"
	"strconv"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

const DefaultConnectorApplicationStreams = 256

// ConnectorResources bounds one inner peer session. receive bytes includes
// reserved control credit; it is a flow-control budget, not preallocated memory.
type ConnectorResources struct {
	Streams      int   `json:"streams,omitempty"`
	ReceiveBytes int64 `json:"receive_bytes,omitempty"`
}

func (r ConnectorResources) Resolve(lookup func(string) (string, bool), prefix string) (ConnectorResources, error) {
	streams := int64(r.Streams)
	for _, field := range []struct {
		name     string
		value    *int64
		fallback int64
	}{
		{"STREAMS", &streams, DefaultConnectorApplicationStreams},
		{"RECEIVE_BYTES", &r.ReceiveBytes, 128 << 20},
	} {
		name := prefix + "_" + field.name
		if *field.value == 0 && lookup != nil {
			if text, found := lookup(name); found {
				value, err := strconv.ParseInt(text, 10, 64)
				if err != nil || value <= 0 {
					return r, fmt.Errorf("%s must be a positive integer", name)
				}
				*field.value = value
			}
		}
		if *field.value < 0 {
			return r, fmt.Errorf("%s must be positive", name)
		}
		if *field.value == 0 {
			*field.value = field.fallback
		}
	}
	if uint64(r.ReceiveBytes) > quicvarint.Max {
		return r, fmt.Errorf("%s_RECEIVE_BYTES exceeds the QUIC protocol maximum", prefix)
	}
	if int64(int(streams)) != streams {
		return r, fmt.Errorf("%s_RECEIVE_BYTES must provide at least 8 KiB per stream plus three control streams", prefix)
	}
	r.Streams = int(streams)
	if _, err := (muxsession.QUICResources{Streams: r.Streams, ControlStreams: 1, ControlUniStreams: 2, ReceiveBytes: r.ReceiveBytes}).QUICConfig(); err != nil {
		return r, fmt.Errorf("%s_RECEIVE_BYTES must provide at least 8 KiB per stream plus three control streams", prefix)
	}
	return r, nil
}

// ConnectorQUICConfig selects default peer resources for low-level consumers.
func ConnectorQUICConfig() *quic.Config {
	config, _ := (ConnectorResources{}).QUICConfig()
	return config
}

// QUICConfig reserves control credit even when all application streams stop
// reading. stream windows shrink as concurrency grows within the byte budget.
func (r ConnectorResources) QUICConfig() (*quic.Config, error) {
	r, err := r.Resolve(nil, "connector")
	if err != nil {
		return nil, err
	}
	config, err := (muxsession.QUICResources{Streams: r.Streams, ControlStreams: 1, ControlUniStreams: 2, ReceiveBytes: r.ReceiveBytes}).QUICConfig()
	if err != nil {
		return nil, err
	}
	config.InitialPacketSize, config.DisablePathMTUDiscovery = tunnelv1.MaxPeerPacketBytes, true
	config.MaxIdleTimeout, config.KeepAlivePeriod = 30*time.Second, 10*time.Second
	return config, nil
}
