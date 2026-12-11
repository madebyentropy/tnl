package tunnelv1

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// exact EOF means no next frame header was consumed, in either direction.
func TestConnectorPermissionShutdownTruncatedFrameIsNotCleanEOF(t *testing.T) {
	header := binary.BigEndian.AppendUint32(nil, 8)
	for _, direction := range []string{"request", "response"} {
		for _, test := range []struct {
			name string
			wire []byte
			want error
		}{
			{name: "between-frames", want: io.EOF},
			{name: "partial-header", wire: []byte{0, 0}, want: io.ErrUnexpectedEOF},
			{name: "complete-header-no-payload", wire: header, want: io.ErrUnexpectedEOF},
			{name: "partial-payload", wire: append(bytes.Clone(header), '{'), want: io.ErrUnexpectedEOF},
		} {
			t.Run(direction+"/"+test.name, func(t *testing.T) {
				var err error
				if direction == "request" {
					_, err = ReadConnectorControlMessage(bytes.NewReader(test.wire))
				} else {
					_, err = ReadConnectorPermissionResult(bytes.NewReader(test.wire))
				}
				if err != test.want {
					t.Fatalf("%s decode after %d frame bytes: got %v, want %v; exact EOF must mean no next header was consumed", direction, len(test.wire), err, test.want)
				}
			})
		}
	}
}
