package tunnel

import "testing"

func TestConnectorQUICResourcesKeepDefaultsAndControlLayout(t *testing.T) {
	config := ConnectorQUICConfig()
	if config.MaxIncomingStreams != DefaultConnectorApplicationStreams+1 || config.MaxIncomingUniStreams != 2 ||
		config.MaxConnectionReceiveWindow != 128<<20 || config.MaxStreamReceiveWindow != (128<<20)/(2*(DefaultConnectorApplicationStreams+3)) {
		t.Fatal("shared calculation changed connector defaults or permission/signaling credit", config)
	}
	for _, invalid := range []ConnectorResources{
		{Streams: -1}, {ReceiveBytes: -1}, {ReceiveBytes: 1 << 62}, {Streams: 4096, ReceiveBytes: 1 << 20},
		{Streams: int(^uint(0) >> 1), ReceiveBytes: 1<<63 - 1},
	} {
		if _, err := invalid.QUICConfig(); err == nil {
			t.Fatal("accepted invalid resource budget", invalid)
		}
	}
}
