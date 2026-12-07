package naming

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ParseInfrastructureOrigin validates an explicit ingress or relay origin.
// its hostname supplies the TLS identity for both QUIC and WSS.
func ParseInfrastructureOrigin(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || len(value) > 2048 || u.Scheme != "https" || u.User != nil ||
		u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		value != "https://"+u.Host || net.ParseIP(u.Hostname()) != nil {
		return nil, errors.New("infrastructure endpoint must be an exact HTTPS origin without credentials, path, query, or fragment")
	}
	host, err := CanonicalizeHostname(u.Hostname())
	if err != nil || host != u.Hostname() || strings.ToLower(u.Host) != u.Host {
		return nil, errors.New("infrastructure endpoint needs a canonical DNS hostname")
	}
	if u.Host != host {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 || strconv.FormatUint(port, 10) != u.Port() || u.Host != net.JoinHostPort(host, u.Port()) {
			return nil, errors.New("infrastructure endpoint port is invalid")
		}
	}
	return u, nil
}
