package local

import (
	"net"
	"sync"
)

func ownLocalAPIListener(listener net.Listener) net.Listener {
	return &localAPIListener{Listener: listener, close: sync.OnceValue(listener.Close)}
}

// the local owner fences registration before draining publications. net/http
// may still own the same listener until Serve returns; both join one close.
type localAPIListener struct {
	net.Listener
	close func() error
}

func (l *localAPIListener) Close() error { return l.close() }
