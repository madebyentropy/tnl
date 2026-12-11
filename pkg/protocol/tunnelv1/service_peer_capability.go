package tunnelv1

import (
	"bytes"
	"io"
)

// WriteServicePeerProbe writes the zero-length forwarding-header sentinel.
// released v0.2.0-rc.10 relays and publisher dispatchers reject it explicitly
// with InvalidMessage. capable readers reply ReturnPeerAccepted and then read
// the carrier opening on the same stream, under its original setup deadline.
//
// only that pre-header InvalidMessage proves an unsupported participant.
// relays report it upstream as ServicePeerUnsupported after successful local
// cleanup. EOF, timeout, malformed replies and later rejections prove nothing.
// the probe carries no authority, bootstrap, PROXY metadata or visitor bytes.
func WriteServicePeerProbe(w io.Writer) error {
	_, err := io.Copy(w, bytes.NewReader([]byte{0, 0, 0, 0}))
	return err
}
