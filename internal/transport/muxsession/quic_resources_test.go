package muxsession

import "testing"

func TestQUICResourcesReserveControlCreditWithinByteBudget(t *testing.T) {
	for _, streams := range []int{1, 64, 256, 4096} {
		for _, control := range []int{1, 2, 4} {
			config, err := (QUICResources{Streams: streams, ControlStreams: control, ControlUniStreams: 2, ReceiveBytes: 128 << 20}).QUICConfig()
			if err != nil {
				t.Fatal(err)
			}
			if config.MaxIncomingStreams != int64(streams+control) || config.MaxIncomingUniStreams != 2 {
				t.Fatal("application selection lost control or signaling capacity")
			}
			if config.InitialConnectionReceiveWindow != 128<<20 || config.MaxConnectionReceiveWindow != 128<<20 {
				t.Fatal("raising stream count raised the receive-byte budget")
			}
			unreadPayload := uint64(streams+control+2) * config.MaxStreamReceiveWindow
			if unreadPayload > 64<<20 || config.InitialStreamReceiveWindow > config.MaxStreamReceiveWindow {
				t.Fatal("unread payload exceeds its budget")
			}
			// pinned quic-go replenishes connection credit after 25% is consumed.
			if config.InitialConnectionReceiveWindow*3/4 <= unreadPayload {
				t.Fatal("stalled application streams can withhold control credit")
			}
		}
	}
	for _, invalid := range []QUICResources{
		{}, {Streams: -1}, {Streams: 1, ReceiveBytes: -1}, {Streams: 1, ReceiveBytes: 1 << 62},
		{Streams: 4096, ReceiveBytes: 1 << 20},
		{Streams: int(^uint(0) >> 1), ReceiveBytes: 1<<63 - 1},
		{Streams: 1, ControlStreams: -1, ReceiveBytes: 1 << 20},
		{Streams: 1, ControlUniStreams: -1, ReceiveBytes: 1 << 20},
		{Streams: 1, ControlStreams: int(^uint(0) >> 1), ReceiveBytes: 1 << 20},
		{Streams: 1, ControlUniStreams: int(^uint(0) >> 1), ReceiveBytes: 1 << 20},
	} {
		if _, err := invalid.QUICConfig(); err == nil {
			t.Fatal("accepted invalid resource budget", invalid)
		}
	}
}

func TestQUICResourcesRequireExplicitBudgetAndControlLayout(t *testing.T) {
	config, err := (QUICResources{Streams: 1, ReceiveBytes: 8 << 10}).QUICConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.MaxIncomingStreams != 1 || config.MaxIncomingUniStreams != -1 ||
		config.MaxStreamReceiveWindow != 4<<10 || config.MaxConnectionReceiveWindow != 8<<10 {
		t.Fatal("minimal budget acquired implicit streams or credit", config)
	}
	if _, err := (QUICResources{Streams: 1, ControlStreams: 1, ReceiveBytes: 8 << 10}).QUICConfig(); err == nil {
		t.Fatal("control streams were not included in the byte budget")
	}
}
