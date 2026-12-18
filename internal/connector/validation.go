package connector

import (
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/connector/kubeconfig"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/serviceendpoint"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func publisherCLIError(message string) error {
	return failure.Wrap("select publisher identity", failure.InvalidTunnelFlags, errors.New(message))
}

type connectionAuthentication string

const (
	connectionConnector connectionAuthentication = "connector"
)

type Profile struct {
	Schema            int                      `json:"schema"`
	ServiceID         string                   `json:"service_id"`
	Protocol          config.ProtocolName      `json:"protocol"`
	Hostname          string                   `json:"hostname"`
	ConnectorHostname string                   `json:"connector_hostname,omitempty"`
	ServicePort       int                      `json:"service_port"`
	Host              string                   `json:"host"`
	Port              int                      `json:"port"`
	Public            bool                     `json:"public"`
	ConnectorRequired bool                     `json:"connector_required"`
	Authentication    connectionAuthentication `json:"authentication"`
	Instructions      []string                 `json:"instructions,omitempty"`
	JobID             string                   `json:"job_id,omitempty"`
	Command           []string                 `json:"command"`
	URL               string                   `json:"url,omitempty"`
	TLS               string                   `json:"tls"`
	ServerCAFile      string                   `json:"server_ca_file,omitempty"`
	Kubeconfig        *kubeconfig.Result       `json:"kubeconfig,omitempty"`
	Namespace         string                   `json:"namespace,omitempty"`
}

func (p Profile) DatabaseHost() string {
	if p.ConnectorHostname != "" {
		return p.ConnectorHostname
	}
	return p.Hostname
}

// keep the copyable URI and the libpq environment on the same dial and trust
// settings. database, user and password remain the visitor's responsibility.
func (p Profile) postgresOptions() url.Values {
	return url.Values{"hostaddr": {p.Host}, "sslmode": {"verify-full"}, "sslrootcert": {"system"}, "channel_binding": {"disable"}, "gssencmode": {"disable"}}
}

func (p Profile) postgresEnvironment(env []string) []string {
	// PGSERVICE can replace the listener and TLS settings before libpq reads
	// environment defaults. keep the caller's login and database selection.
	env = slices.DeleteFunc(env, func(entry string) bool { return strings.HasPrefix(entry, "PGSERVICE=") })
	env = append(env, "PGHOST="+p.DatabaseHost(), "PGPORT="+strconv.Itoa(p.Port), "PGSSLNEGOTIATION=postgres")
	for name, value := range p.postgresOptions() {
		env = append(env, "PG"+strings.ToUpper(strings.ReplaceAll(name, "_", ""))+"="+value[0])
	}
	return env
}

func serviceConnectionProfile(service controlv1.ServiceSummary, listen, alias string) (Profile, error) {
	profile := Profile{Schema: 1, ServiceID: service.Id, Protocol: config.ProtocolName(service.Protocol)}
	if err := ValidateService(service); err != nil {
		return profile, err
	}
	endpoint := service.Endpoint
	hostname := endpoint.Hostname
	if alias != "" && alias != naming.DatabaseConnectorHostname(string(profile.Protocol), hostname) {
		return profile, connectModeError(failure.ConnectProtocolMismatch)
	}
	profile.ConnectorHostname = alias
	address, err := connectListen(listen)
	if err != nil {
		return profile, err
	}
	host, port, _ := net.SplitHostPort(address)
	profile.Hostname, profile.Public = hostname, endpoint.Public
	profile.ServicePort = endpoint.Port
	profile.Host, profile.Port = host, 0
	profile.Port, _ = strconv.Atoi(port)
	profile.ConnectorRequired = true
	profile.Authentication = connectionConnector
	managedAddress := net.JoinHostPort(profile.DatabaseHost(), port)
	switch profile.Protocol {
	case config.ProtocolKubernetes:
		profile.TLS = "HTTPS; managed tnl hostname; system roots; independent cluster CA verification by publisher"
		profile.URL = "https://" + managedAddress
	case config.ProtocolHTTP:
		profile.TLS = "HTTPS with server hostname verification"
		profile.URL = "https://" + hostname + "/"
		profile.Command = []string{"curl", "--noproxy", hostname, "--connect-to", net.JoinHostPort(hostname, "443") + ":" + address, profile.URL}
		profile.Instructions = []string{"curl below dials the local listener while keeping the service's HTTPS authority", "a browser uses the public endpoint when enabled; connector access needs a client-specific dial override"}
	case config.ProtocolPostgres:
		profile.TLS = "PostgreSQL SSLRequest; verify-full; system roots"
		endpoint := url.URL{Scheme: "postgresql", Host: managedAddress, Path: "/", RawQuery: profile.postgresOptions().Encode()}
		profile.Command = []string{"psql", endpoint.String()}
	case config.ProtocolMySQL:
		roots, err := nativeMySQLRoots()
		if err != nil {
			return profile, err
		}
		profile.TLS = "MySQL SSLRequest; verified service hostname; system CA bundle"
		profile.ServerCAFile = roots
		if alias != "" {
			profile.Command = []string{"mysql", "--protocol=TCP", "--host=" + alias, "--port=" + port, "--ssl-mode=VERIFY_IDENTITY", "--ssl-ca=" + roots}
			break
		}
		profile.Instructions = []string{"use a MySQL driver that dials " + address + " while verifying the TLS server as " + hostname,
			"for the mysql CLI use --client mysql with a local DNS mapping, or use the SDK mysql2 connection factory",
			"keep certificate and hostname verification enabled"}
	case config.ProtocolTCP:
		profile.TLS = "tnl verifies the service hostname before opaque bytes"
		profile.Command = []string{"nc", host, port}
	}
	return profile, nil
}

// mysql requires an explicit CA file even in VERIFY_IDENTITY mode. use the
// platform/OpenSSL server roots, never control's application-client issuer.
func nativeMySQLRoots() (string, error) {
	paths := []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/pki/tls/cacert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem"}
	if selected := os.Getenv("SSL_CERT_FILE"); selected != "" {
		paths = []string{selected}
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(file, (4<<20)+1))
		_ = file.Close()
		if readErr != nil || len(data) > 4<<20 || !x509.NewCertPool().AppendCertsFromPEM(data) {
			continue
		}
		if absolute, err := filepath.Abs(path); err == nil {
			return absolute, nil
		}
	}
	return "", failure.Wrap("select mysql server roots", failure.ConnectServerRootsUnavailable, os.ErrNotExist)
}

// ValidateService checks the approved managed endpoint before local preparation.
func ValidateService(service controlv1.ServiceSummary) error {
	if !opaqueid.Valid(service.Id, opaqueid.ServicePrefix) || !config.ProtocolName(service.Protocol).Valid() || service.Endpoint == nil || !service.Enabled {
		return publisherCLIError("service has no managed TLS endpoint; refresh its applied configuration")
	}
	endpoint := service.Endpoint
	if !serviceendpoint.Valid(string(service.Protocol), endpoint.Hostname, endpoint.Port, endpoint.Public) {
		return publisherCLIError("service returned an invalid managed TLS endpoint")
	}
	return nil
}
