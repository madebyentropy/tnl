package targettransport

import (
	"errors"
	"net"
)

var ErrTargetPlaintext = errors.New("plaintext target requires an actual loopback or Unix peer, or explicit allow_plaintext")

// CheckPlaintext fences the actual socket before negotiation or application
// bytes. container, private, and link-local addresses are not local exceptions.
func (t Transport) CheckPlaintext(backend net.Conn) error {
	if t.TLS != nil || t.Security.AllowPlaintext {
		return nil
	}
	if backend != nil {
		switch peer := backend.RemoteAddr().(type) {
		case *net.TCPAddr:
			if peer != nil && peer.Zone == "" && peer.IP.IsLoopback() {
				return nil
			}
		case *net.UnixAddr:
			if peer != nil && peer.Net == "unix" {
				return nil
			}
		}
	}
	return rejected(ErrTargetPlaintext)
}
