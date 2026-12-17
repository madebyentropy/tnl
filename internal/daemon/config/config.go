package config

import (
	"errors"
	"fmt"
	"net"
	"time"

	controlproxy "github.com/madebyentropy/tnl/internal/control/proxy"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	ingresspool "github.com/madebyentropy/tnl/internal/naming/ingresspool"
	"github.com/madebyentropy/tnl/internal/policy/controloutage"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/region"
	serverhttp "github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/transport/proxyproto"
)

const defaultACMEDirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"

func (c Config) validateCredentials() error {
	// each receiver accepts only its own credential.
	for _, p := range []struct {
		current, previous string
		required, rotates bool
		op                failure.Operation
	}{
		{c.ForwardingCredential, c.ForwardingCredentialPrevious, c.Role == RoleIngress || c.Role == RoleRelay, c.Role == RoleRelay, "configure forwarding credential"},
		{c.EnrollmentCredential, "", c.Role == RoleIngress || c.Role == RoleRelay, false, "configure process enrollment credential"},
	} {
		if !p.required && p.current != "" || !p.rotates && p.previous != "" {
			return failure.Wrap(p.op, failure.ServerClusterSecretInvalid, errors.New("credential does not belong to this role"))
		}
		if p.required {
			if _, err := serverhttp.NewBearerSecrets(p.current, p.previous); err != nil {
				return failure.Wrap(p.op, failure.ServerClusterSecretInvalid, err)
			}
		}
	}
	if c.EnrollmentCredential != "" && (c.EnrollmentCredential == c.ForwardingCredential ||
		c.EnrollmentCredential == c.ForwardingCredentialPrevious) {
		return failure.Wrap("configure process enrollment credential", failure.ServerClusterSecretInvalid, errors.New("enrollment and forwarding credentials must be distinct"))
	}
	if (c.ProcessEnrollmentFile != "") != (c.Role == RoleControl) {
		return failure.Wrap("configure process enrollment", failure.ServerConfigInvalid, errors.New("only split control requires a process enrollment file"))
	}
	return nil
}

// Role selects the role hosted by one tnld process.
type Role string

const (
	RoleStandalone Role = "standalone"
	RoleControl    Role = "control"
	RoleIngress    Role = "ingress"
	RoleRelay      Role = "relay"

	minimumAccessTokenLifetime  = 5 * time.Minute
	maximumAccessTokenLifetime  = 30 * 24 * time.Hour
	maximumRefreshTokenLifetime = 365 * 24 * time.Hour
)

func (r Role) RunsControl() bool { return r == RoleStandalone || r == RoleControl }
func (r Role) RunsIngress() bool { return r == RoleStandalone || r == RoleIngress }
func (r Role) RunsRelay() bool   { return r == RoleStandalone || r == RoleRelay }

// Config configures one tnld serving process. migration URLs are intentionally
// absent: tnld migrate reads TNLD_DATABASE_DIRECT_URL separately.
type Config struct {
	Role Role `name:"role" env:"TNLD_ROLE" default:"standalone" enum:"standalone,control,ingress,relay" help:"Process role: ${enum}."`

	DatabaseURL                      string   `name:"database-url" env:"TNLD_DATABASE_URL" help:"Pooled PostgreSQL URL used by control and standalone."`
	AWSIntegrationCatalogFile        string   `name:"aws-integration-catalog-file" env:"TNLD_AWS_INTEGRATION_CATALOG_FILE" type:"path" help:"Regional AWS template and publisher artifact pins for the integration setup page."`
	AllowClassicalDatabaseTLS        bool     `name:"allow-classical-database-tls" env:"TNLD_ALLOW_CLASSICAL_DATABASE_TLS" default:"false" help:"Permit classical TLS 1.3 key agreement for control-state PostgreSQL. Hybrid remains preferred; certificate and hostname verification remain required."`
	DisablePreparedStatements        bool     `name:"disable-prepared-statements" env:"TNLD_DISABLE_PREPARED_STATEMENTS" help:"Use ordinary SQL execution on the control database pool. Set for transaction poolers without prepared-statement support."`
	MetricsListen                    string   `name:"metrics-listen" env:"TNLD_METRICS_LISTEN" default:"127.0.0.1:9090" help:"Private Prometheus listen address; empty disables metrics."`
	HostedAdoptionEnabled            bool     `name:"hosted-adoption-enabled" env:"TNLD_HOSTED_ADOPTION_ENABLED" help:"Opt in to aggregate counts of OIDC accounts owning a service with a ready service run in the current 1, 7, and 30 UTC calendar days. Configure exact internal exclusions before enabling."`
	HostedAdoptionExcludedSubjects   []string `name:"hosted-adoption-excluded-subject" env:"TNLD_HOSTED_ADOPTION_EXCLUDED_SUBJECTS" help:"Exact account subjects at the configured OIDC issuer excluded from hosted adoption. No account identifiers enter exported metrics."`
	HostedAdoptionExcludedTeams      []string `name:"hosted-adoption-excluded-team" env:"TNLD_HOSTED_ADOPTION_EXCLUDED_TEAMS" help:"Exact team IDs excluded from hosted adoption, including internal and monitoring teams."`
	HostedAdoptionExcludedPublishers []string `name:"hosted-adoption-excluded-publisher" env:"TNLD_HOSTED_ADOPTION_EXCLUDED_PUBLISHERS" help:"Exact publisher identity IDs excluded from hosted adoption."`

	ProjectPublisherLimits map[string]int `name:"project-publisher-limit" env:"TNLD_PROJECT_PUBLISHER_LIMITS" help:"Limit live publishers per project (TEAM_ID/PROJECT_KEY=LIMIT). Each process counts once across environments. Omit for no project limit."`

	ControlListen                string             `name:"control-listen" env:"TNLD_CONTROL_LISTEN" help:"Control listener for native HTTPS or a private HTTP backend behind a trusted HTTPS proxy."`
	ControlHTTPListen            string             `name:"control-http-listen" env:"TNLD_CONTROL_HTTP_LISTEN" help:"Optional HTTP redirect and readiness listener for native control HTTPS."`
	PublicControlCertificateFile string             `name:"control-tls-certificate-file" env:"TNLD_CONTROL_TLS_CERTIFICATE_FILE" type:"path" help:"Static certificate chain for public control HTTPS instead of managed DNS-01."`
	PublicControlKeyFile         string             `name:"control-tls-private-key-file" env:"TNLD_CONTROL_TLS_PRIVATE_KEY_FILE" type:"path" help:"Private key for the static public control HTTPS certificate."`
	ControlTrustedProxies        []string           `name:"control-trusted-proxies" env:"TNLD_CONTROL_TRUSTED_PROXIES" default:"127.0.0.1/32,::1/128" help:"Exact trusted control HTTPS proxy peer CIDRs."`
	ControlProxyMode             controlproxy.Mode  `name:"control-proxy-mode" env:"TNLD_CONTROL_PROXY_MODE" enum:"direct-tls,proxy-v2,single-xff,last-xff" help:"Serve HTTPS directly (direct-tls) or behind a trusted TCP proxy (proxy-v2). For external HTTPS termination use single-xff or last-xff."`
	PrivateControlListen         string             `name:"private-control-listen" env:"TNLD_PRIVATE_CONTROL_LISTEN" help:"Private control API listen address for ingress and relays."`
	IngressListen                string             `name:"ingress-listen" env:"TNLD_INGRESS_LISTEN" help:"Public visitor TCP listen address."`
	PathSelection                pathselection.Mode `name:"path-selection" env:"TNLD_PATH_SELECTION" default:"auto" enum:"auto,prefer-direct" help:"Outgoing ingress peer delivery: auto selects by sustained quality; prefer-direct prefers healthy direct UDP. Both retain relay fallback."`
	IngressPeerListen            string             `name:"ingress-peer-listen" env:"TNLD_INGRESS_PEER_LISTEN" help:"Optional UDP bind address for ingress-to-publisher peers. Defaults to an automatically allocated port; independent of visitor TCP and Global Accelerator."`
	IngressPeerLimit             int                `name:"ingress-peer-limit" env:"TNLD_INGRESS_PEER_LIMIT" help:"Distinct shared publisher peers per ingress process, including setup and retirement. Exhaustion rejects new peers; existing visitors continue."`
	IngressRelayConnectionLimit  int                `name:"ingress-relay-connection-limit" env:"TNLD_INGRESS_RELAY_CONNECTION_LIMIT" help:"Pooled connections to relay processes per ingress process, including setup and retirement. Exhaustion rejects new connections; existing connections continue."`
	IngressHTTPListen            string             `name:"ingress-http-listen" env:"TNLD_INGRESS_HTTP_LISTEN" help:"Optional plaintext HTTP listener that redirects to the same hostname on HTTPS port 443."`
	IngressHTTPConnectionLimit   int                `name:"ingress-http-connection-limit" env:"TNLD_INGRESS_HTTP_CONNECTION_LIMIT" default:"-1" help:"Maximum concurrent HTTP redirect connections per process; -1 sizes from process resources."`
	RelayTCPListen               string             `name:"relay-tcp-listen" env:"TNLD_RELAY_TCP_LISTEN" help:"Public WSS publisher-connection listen address."`
	AllowClassicalRelayTLS       bool               `name:"allow-classical-relay-tls" env:"TNLD_ALLOW_CLASSICAL_RELAY_TLS" default:"false" help:"Permit classical TLS 1.3 key agreement on public relay WSS. Hybrid remains preferred; QUIC and internal forwarding stay hybrid-only."`
	RelayUDPListen               string             `name:"relay-udp-listen" env:"TNLD_RELAY_UDP_LISTEN" help:"Public QUIC publisher-connection listen address."`
	InternalRelayListen          string             `name:"internal-relay-listen" env:"TNLD_INTERNAL_RELAY_LISTEN" help:"Internal forwarding listen address (QUIC/UDP and WSS/TCP)."`
	DNSServer                    string             `name:"dns-server" env:"TNLD_DNS_SERVER" help:"DNS resolver used to verify custom domains. Defaults to the system resolver."`

	ServerDomain                      string                `name:"server-domain" env:"TNLD_SERVER_DOMAIN" help:"Infrastructure DNS suffix used to derive control, ingress, and relay hostnames."`
	ControlURL                        string                `name:"control-url" env:"TNLD_CONTROL_URL" help:"External control HTTPS origin; defaults to https://control.<server-domain>."`
	ControlHostname                   string                `name:"control-hostname" env:"TNLD_CONTROL_HOSTNAME" help:"Control API hostname used by ingress and relay processes."`
	PrivateControlAddress             string                `name:"private-control-address" env:"TNLD_PRIVATE_CONTROL_ADDRESS" help:"Optional private control host and port dialed by ingress and relay processes."`
	ManagedDomain                     string                `name:"managed-domain" env:"TNLD_MANAGED_DOMAIN" help:"Server-controlled domain used for namespaces."`
	ManagedURLMode                    naming.ManagedURLMode `name:"managed-url-mode" env:"TNLD_MANAGED_URL_MODE" default:"simple" enum:"simple,generated" help:"Managed-domain service hostname labels: ${enum}."`
	ManagedDomainMaxMemberChildLabels int                   `name:"managed-domain-max-member-child-labels" env:"TNLD_MANAGED_DOMAIN_MAX_MEMBER_CHILD_LABELS" default:"0" help:"Maximum labels beneath a member namespace on the managed domain; 0 uses DNS length limits only."`
	CustomDomainsEnabled              bool                  `name:"custom-domains-enabled" env:"TNLD_CUSTOM_DOMAINS_ENABLED" help:"Allow teams to add custom domains; requires managed DNS automation."`

	ControlTLSCertificateFile       string            `name:"private-control-tls-certificate-file" env:"TNLD_PRIVATE_CONTROL_TLS_CERTIFICATE_FILE" type:"path" help:"Certificate chain for authenticated internal control HTTPS."`
	ControlTLSPrivateKeyFile        string            `name:"private-control-tls-private-key-file" env:"TNLD_PRIVATE_CONTROL_TLS_PRIVATE_KEY_FILE" type:"path" help:"Private key for authenticated internal control HTTPS."`
	RelayTLSCertificateFile         string            `name:"relay-tls-certificate-file" env:"TNLD_RELAY_TLS_CERTIFICATE_FILE" type:"path" help:"Optional static relay transport certificate chain."`
	RelayTLSPrivateKeyFile          string            `name:"relay-tls-private-key-file" env:"TNLD_RELAY_TLS_PRIVATE_KEY_FILE" type:"path" help:"Optional static relay transport private key."`
	IngressRTTURL                   string            `name:"ingress-rtt-url" env:"TNLD_INGRESS_RTT_URL" help:"Opt-in experimental ingress RTT HTTPS origin served by this ingress process; must be explicitly advertised by control."`
	IngressEntrypoints              map[string]string `name:"ingress-entrypoint" env:"TNLD_INGRESS_ENTRYPOINTS" help:"Opt-in experimental ingress RTT endpoints advertised by control (HTTPS_ORIGIN=INGRESS_POOL_ID). Repeat for independently reachable services."`
	IngressTLSCertificateFile       string            `name:"ingress-tls-certificate-file" env:"TNLD_INGRESS_TLS_CERTIFICATE_FILE" type:"path" help:"Optional mounted certificate chain for the ingress RTT hostname only."`
	IngressTLSPrivateKeyFile        string            `name:"ingress-tls-private-key-file" env:"TNLD_INGRESS_TLS_PRIVATE_KEY_FILE" type:"path" help:"Optional mounted private key for the ingress RTT hostname only."`
	IngressRTTConnectionLimit       int               `name:"ingress-rtt-connection-limit" env:"TNLD_INGRESS_RTT_CONNECTION_LIMIT" default:"64" help:"Concurrent ingress RTT probes per process; excess probes are rejected without affecting visitor connections."`
	IngressRTTSourceConnectionLimit int               `name:"ingress-rtt-source-connection-limit" env:"TNLD_INGRESS_RTT_SOURCE_CONNECTION_LIMIT" default:"4" help:"Concurrent ingress RTT probes per source IP on each process; excess probes are rejected."`
	ACMEDirectoryURL                string            `name:"acme-directory-url" env:"TNLD_ACME_DIRECTORY_URL" help:"ACME directory URL for automatic public certificates."`
	ACMEEmail                       string            `name:"acme-email" env:"TNLD_ACME_EMAIL" help:"ACME account contact email."`
	ACMEAcceptTerms                 bool              `name:"acme-accept-terms" env:"TNLD_ACME_ACCEPT_TERMS" help:"Explicitly accept the ACME directory terms."`
	ACMEProfile                     string            `name:"acme-profile" env:"TNLD_ACME_PROFILE" default:"tlsserver" help:"ACME certificate profile."`
	ServiceCertificateWorkers       int               `name:"service-certificate-workers" env:"TNLD_SERVICE_CERTIFICATE_WORKERS" default:"8" help:"Concurrent service certificate workers per control process (positive integer)."`

	OIDCIssuer              string            `name:"oidc-issuer" env:"TNLD_OIDC_ISSUER" help:"OIDC issuer used by the authority."`
	OIDCClientID            string            `name:"oidc-client-id" env:"TNLD_OIDC_CLIENT_ID" help:"OIDC client ID used by the authority."`
	OIDCClientSecret        string            `name:"oidc-client-secret" env:"TNLD_OIDC_CLIENT_SECRET" help:"Optional secret for control's OIDC server client."`
	OIDCAdmissionFile       string            `name:"oidc-admission-file" env:"TNLD_OIDC_ADMISSION_FILE" type:"path" help:"JSON admission rules for the configured direct OIDC issuer."`
	InitialAdministrators   []string          `name:"initial-administrator" env:"TNLD_INITIAL_ADMINISTRATORS" help:"Exact subject at the configured OIDC issuer; grants administrator once."`
	InitialTeamOwners       map[string]string `name:"initial-team-owner" env:"TNLD_INITIAL_TEAM_OWNERS" help:"Organization team=subject at the configured OIDC issuer; seeds ownership once."`
	DefaultTeam             string            `name:"default-team" env:"TNLD_DEFAULT_TEAM" help:"Initial team selected for explicitly eligible identities."`
	DefaultTeamMembers      []string          `name:"default-team-member" env:"TNLD_DEFAULT_TEAM_MEMBERS" help:"Exact OIDC subject eligible for initial default-team membership; applied once."`
	WebServiceSecret        string            `name:"web-service-secret" env:"TNLD_WEB_SERVICE_SECRET" help:"Scoped credential for identity-context and website invitation operations."`
	OIDCScopes              []string          `name:"oidc-scope" env:"TNLD_OIDC_SCOPES" help:"OIDC scope requested by clients; repeat for each scope."`
	AccessTokenLifetime     time.Duration     `name:"access-token-lifetime" env:"TNLD_ACCESS_TOKEN_LIFETIME" default:"1h" help:"Lifetime of newly issued access tokens."`
	RefreshTokenLifetime    time.Duration     `name:"refresh-token-lifetime" env:"TNLD_REFRESH_TOKEN_LIFETIME" default:"720h" help:"Absolute lifetime of newly issued control sessions."`
	GuestDemoEnabled        bool              `name:"guest-demo-enabled" env:"TNLD_GUEST_DEMO_ENABLED" help:"Allow limited anonymous tnl publish --demo runs."`
	ControlOutageTolerance  time.Duration     `name:"control-outage-tolerance" env:"TNLD_CONTROL_OUTAGE_TOLERANCE" default:"5m" help:"Control-issued serving allowance since the last successful confirmation; earlier actual expiry still wins."`
	ServiceRunLeaseDuration time.Duration     `name:"service-run-lease-duration" env:"TNLD_SERVICE_RUN_LEASE_DURATION" default:"90s" help:"Control-issued publisher liveness lease (at least 1s). Active publishers renew around one third of the granted lifetime."`

	EmailURL      string `name:"email-url" env:"TNLD_EMAIL_URL" help:"HTTPS origin of the invitation email receiver."`
	WebhookSecret string `name:"webhook-secret" env:"TNLD_WEBHOOK_SECRET" help:"Shared secret for invitation email delivery."`

	Route53Region          string   `name:"route53-region" env:"TNLD_ROUTE53_REGION" default:"us-east-1" help:"AWS region used to sign Route 53 requests."`
	Route53ManagedZoneID   string   `name:"route53-managed-zone-id" env:"TNLD_ROUTE53_MANAGED_ZONE_ID" help:"Existing Route 53 hosted zone ID for the managed domain; enables DNS automation."`
	Route53ServerZoneID    string   `name:"route53-server-zone-id" env:"TNLD_ROUTE53_SERVER_ZONE_ID" help:"Existing Route 53 hosted zone ID for the server domain; enables relay certificate DNS-01."`
	Route53DelegationSetID string   `name:"route53-delegation-set-id" env:"TNLD_ROUTE53_DELEGATION_SET_ID" help:"Reusable Route 53 delegation set ID for branded custom domains."`
	NameserverDomain       string   `name:"nameserver-domain" env:"TNLD_NAMESERVER_DOMAIN" help:"Domain for ns1 through ns4. Defaults to the server domain when a delegation set is configured."`
	IngressIPv4Addresses   []string `name:"ingress-ipv4-address" env:"TNLD_INGRESS_IPV4_ADDRESSES" help:"Stable public IPv4 addresses for the primary ingress pool; at most 16 distinct addresses."`
	IngressIPv6Addresses   []string `name:"ingress-ipv6-address" env:"TNLD_INGRESS_IPV6_ADDRESSES" help:"Stable public IPv6 addresses for the primary ingress pool; at most 16 distinct addresses."`

	ProcessEnrollmentFile        string `name:"process-enrollment-file" env:"TNLD_PROCESS_ENROLLMENT_FILE" type:"path" help:"Control's JSON enrollment keys scoped to a role, region, and ingress pool or relay service."`
	EnrollmentCredential         string `name:"enrollment-credential" env:"TNLD_ENROLLMENT_CREDENTIAL" help:"Scoped key used to enroll this ingress or relay process directly with private control."`
	ForwardingCredential         string `name:"forwarding-credential" env:"TNLD_FORWARDING_CREDENTIAL" help:"Credential for ingress-to-relay visitor forwarding."`
	ForwardingCredentialPrevious string `name:"forwarding-credential-previous" env:"TNLD_FORWARDING_CREDENTIAL_PREVIOUS" help:"Previous forwarding credential accepted by relays during rotation."`
	StorageKey                   string `name:"storage-key" env:"TNLD_STORAGE_KEY" help:"Unpadded base64url AES-256 key used to encrypt recoverable PostgreSQL secrets."`
	StorageKeyPrevious           string `name:"storage-key-previous" env:"TNLD_STORAGE_KEY_PREVIOUS" help:"Previous storage key retained only during re-encryption."`

	TrafficDefaultConnections        int           `name:"traffic-default-connections" env:"TNLD_TRAFFIC_DEFAULT_CONNECTIONS" default:"1024" help:"Default concurrent visitor connections per service run on each ingress process."`
	TrafficDefaultRate               int           `name:"traffic-default-rate" env:"TNLD_TRAFFIC_DEFAULT_RATE" default:"1000" help:"Default new visitor connections per traffic rate period."`
	TrafficDefaultRatePer            time.Duration `name:"traffic-default-rate-per" env:"TNLD_TRAFFIC_DEFAULT_RATE_PER" default:"1s" help:"Default visitor connection rate period."`
	TrafficDefaultBurst              int           `name:"traffic-default-burst" env:"TNLD_TRAFFIC_DEFAULT_BURST" default:"2000" help:"Default new visitor connection burst."`
	TrafficDefaultUploadBytes        int64         `name:"traffic-default-upload-bytes" env:"TNLD_TRAFFIC_DEFAULT_UPLOAD_BYTES" default:"134217728" help:"Default encrypted visitor upload bytes per second."`
	TrafficDefaultDownloadBytes      int64         `name:"traffic-default-download-bytes" env:"TNLD_TRAFFIC_DEFAULT_DOWNLOAD_BYTES" default:"268435456" help:"Default encrypted visitor download bytes per second."`
	TrafficDefaultTotalConnections   int64         `name:"traffic-default-total-connections" env:"TNLD_TRAFFIC_DEFAULT_TOTAL_CONNECTIONS" default:"0" help:"Default total visitor connections per service run and ingress process; 0 is unlimited."`
	TrafficDefaultTotalUploadBytes   int64         `name:"traffic-default-total-upload-bytes" env:"TNLD_TRAFFIC_DEFAULT_TOTAL_UPLOAD_BYTES" default:"0" help:"Default total encrypted upload bytes per service run and ingress process; 0 is unlimited."`
	TrafficDefaultTotalDownloadBytes int64         `name:"traffic-default-total-download-bytes" env:"TNLD_TRAFFIC_DEFAULT_TOTAL_DOWNLOAD_BYTES" default:"0" help:"Default total encrypted download bytes per service run and ingress process; 0 is unlimited."`
	TrafficMaxConnections            int           `name:"traffic-max-connections" env:"TNLD_TRAFFIC_MAX_CONNECTIONS" default:"4096" help:"Maximum selected concurrent visitor connections per service run."`
	TrafficMaxRate                   int           `name:"traffic-max-rate" env:"TNLD_TRAFFIC_MAX_RATE" default:"10000" help:"Maximum selected new visitor connections per maximum traffic rate period."`
	TrafficMaxRatePer                time.Duration `name:"traffic-max-rate-per" env:"TNLD_TRAFFIC_MAX_RATE_PER" default:"1s" help:"Rate period used by the operator connection rate ceiling."`
	TrafficMaxBurst                  int           `name:"traffic-max-burst" env:"TNLD_TRAFFIC_MAX_BURST" default:"20000" help:"Maximum selected visitor connection burst."`
	TrafficMaxUploadBytes            int64         `name:"traffic-max-upload-bytes" env:"TNLD_TRAFFIC_MAX_UPLOAD_BYTES" default:"1073741824" help:"Maximum selected encrypted visitor upload bytes per second."`
	TrafficMaxDownloadBytes          int64         `name:"traffic-max-download-bytes" env:"TNLD_TRAFFIC_MAX_DOWNLOAD_BYTES" default:"2147483648" help:"Maximum selected encrypted visitor download bytes per second."`
	TrafficMaxTotalConnections       int64         `name:"traffic-max-total-connections" env:"TNLD_TRAFFIC_MAX_TOTAL_CONNECTIONS" default:"0" help:"Maximum selected total connections per service run and ingress process; 0 is unlimited."`
	TrafficMaxTotalUploadBytes       int64         `name:"traffic-max-total-upload-bytes" env:"TNLD_TRAFFIC_MAX_TOTAL_UPLOAD_BYTES" default:"0" help:"Maximum selected total encrypted upload bytes per service run and ingress process; 0 is unlimited."`
	TrafficMaxTotalDownloadBytes     int64         `name:"traffic-max-total-download-bytes" env:"TNLD_TRAFFIC_MAX_TOTAL_DOWNLOAD_BYTES" default:"0" help:"Maximum selected total encrypted download bytes per service run and ingress process; 0 is unlimited."`
	TrafficSourceConnections         int           `name:"traffic-source-connections" env:"TNLD_TRAFFIC_SOURCE_CONNECTIONS" default:"4096" help:"Concurrent visitor connections per IPv4 address or IPv6 /64 on each ingress process."`
	TrafficSourceRate                int           `name:"traffic-source-rate" env:"TNLD_TRAFFIC_SOURCE_RATE" default:"2000" help:"Visitor connection attempts per source per second."`
	TrafficSourceBurst               int           `name:"traffic-source-burst" env:"TNLD_TRAFFIC_SOURCE_BURST" default:"4000" help:"Visitor connection attempt burst per source."`
	TrafficProcessRate               int           `name:"traffic-process-rate" env:"TNLD_TRAFFIC_PROCESS_RATE" default:"10000" help:"Visitor connection attempts per ingress process per second."`
	TrafficProcessBurst              int           `name:"traffic-process-burst" env:"TNLD_TRAFFIC_PROCESS_BURST" default:"20000" help:"Visitor connection attempt burst per ingress process."`
	TrafficProcessUploadBytes        int64         `name:"traffic-process-upload-bytes" env:"TNLD_TRAFFIC_PROCESS_UPLOAD_BYTES" default:"2147483648" help:"Encrypted visitor upload bytes per second per ingress process."`
	TrafficProcessDownloadBytes      int64         `name:"traffic-process-download-bytes" env:"TNLD_TRAFFIC_PROCESS_DOWNLOAD_BYTES" default:"2147483648" help:"Encrypted visitor download bytes per second per ingress process."`
	PendingConnectionLimit           int           `name:"pending-connection-limit" env:"TNLD_PENDING_CONNECTION_LIMIT" default:"4096" help:"Concurrent visitors awaiting authorization per ingress process."`
	PendingServiceConnectionLimit    int           `name:"pending-service-connection-limit" env:"TNLD_PENDING_SERVICE_CONNECTION_LIMIT" default:"256" help:"Concurrent visitors awaiting authorization per service run."`
	PendingSourceConnectionLimit     int           `name:"pending-source-connection-limit" env:"TNLD_PENDING_SOURCE_CONNECTION_LIMIT" default:"128" help:"Concurrent visitors awaiting authorization per source."`
	PendingTimeout                   time.Duration `name:"pending-timeout" env:"TNLD_PENDING_TIMEOUT" default:"10s" help:"Maximum time a visitor may await authorization."`
	PendingUploadBytes               int64         `name:"pending-upload-bytes" env:"TNLD_PENDING_UPLOAD_BYTES" default:"65536" help:"Encrypted upload byte budget while awaiting authorization."`
	PendingDownloadBytes             int64         `name:"pending-download-bytes" env:"TNLD_PENDING_DOWNLOAD_BYTES" default:"131072" help:"Encrypted download byte budget while awaiting authorization."`
	PendingServiceRate               int           `name:"pending-service-rate" env:"TNLD_PENDING_SERVICE_RATE" default:"1000" help:"Pending visitor attempts per service run per second."`
	PendingServiceBurst              int           `name:"pending-service-burst" env:"TNLD_PENDING_SERVICE_BURST" default:"2000" help:"Pending visitor attempt burst per service run."`
	PendingSourceRate                int           `name:"pending-source-rate" env:"TNLD_PENDING_SOURCE_RATE" default:"2000" help:"Pending visitor attempts per source per second."`
	PendingSourceBurst               int           `name:"pending-source-burst" env:"TNLD_PENDING_SOURCE_BURST" default:"4000" help:"Pending visitor attempt burst per source."`

	IngressID             string            `name:"ingress-id" env:"TNLD_INGRESS_ID" help:"Stable ingress process identity."`
	Region                region.ID         `name:"region" env:"TNLD_REGION" default:"local" help:"Provider-qualified region, such as fly:sjc or aws:us-west-2; local makes no geographic claim."`
	RelayEntrypoints      map[string]string `name:"relay-entrypoint" env:"TNLD_RELAY_ENTRYPOINTS" help:"Deployed provider:region=hostname:port relay entrypoints advertised for automatic publisher latency probes."`
	IngressPoolID         ingresspool.ID    `name:"ingress-pool-id" env:"TNLD_INGRESS_POOL_ID" default:"ingress-a" help:"Ingress pool served by this ingress process."`
	ServicePortRanges     []string          `name:"service-port-ranges" env:"TNLD_SERVICE_PORT_RANGES" help:"Primary pool allocation ranges on control (default: 20000-20015). Ingress learns them from control; an explicit ingress value asserts equality."`
	RelayServiceID        string            `name:"relay-service-id" env:"TNLD_RELAY_SERVICE_ID" help:"Stable relay service identity for this relay process."`
	RelayID               string            `name:"relay-id" env:"TNLD_RELAY_ID" help:"Stable relay process identity."`
	RelayAddress          string            `name:"relay-address" env:"TNLD_RELAY_ADDRESS" help:"Relay address advertised by this relay service."`
	RelayConnectorAddress string            `name:"relay-connector-address" env:"TNLD_RELAY_CONNECTOR_ADDRESS" help:"Required exact process hostname and port for connector access."`
	InternalRelayAddress  string            `name:"internal-relay-address" env:"TNLD_INTERNAL_RELAY_ADDRESS" help:"Internal hostname and port advertised by this relay process."`

	ClientHelloConnectionLimit       int           `name:"client-hello-connection-limit" env:"TNLD_CLIENT_HELLO_CONNECTION_LIMIT" default:"-1" help:"Maximum simultaneous public connection metadata and TLS ClientHello inspections (default: automatic)."`
	StandaloneControlConnectionLimit int           `name:"standalone-control-connection-limit" env:"TNLD_STANDALONE_CONTROL_CONNECTION_LIMIT" default:"-1" help:"Maximum control connections handed off by standalone, held until close (default: automatic)."`
	StandaloneRelayConnectionLimit   int           `name:"standalone-relay-connection-limit" env:"TNLD_STANDALONE_RELAY_CONNECTION_LIMIT" default:"-1" help:"Maximum relay TCP connections handed off by standalone, held until close (default: automatic)."`
	VisitorConnectionLimit           int64         `name:"visitor-connection-limit" env:"TNLD_VISITOR_CONNECTION_LIMIT" default:"-1" help:"Maximum concurrent visitor connections (default: automatic)."`
	PublisherConnectionLimit         int64         `name:"publisher-connection-limit" env:"TNLD_PUBLISHER_CONNECTION_LIMIT" default:"-1" help:"Maximum publisher connections held by one relay process (default: automatic)."`
	RelayStreamCapacity              int64         `name:"relay-stream-capacity" env:"TNLD_RELAY_STREAM_CAPACITY" default:"-1" help:"Maximum concurrent visitor streams held by one relay process (default: automatic)."`
	RequireProxyHeader               bool          `name:"require-proxy-header" env:"TNLD_REQUIRE_PROXY_HEADER" help:"Require one trusted outer PROXY v2 header on ingress TCP traffic."`
	IngressTrustedProxies            []string      `name:"ingress-trusted-proxies" env:"TNLD_INGRESS_TRUSTED_PROXIES" help:"Exact trusted peers supplying ingress PROXY v2 source and destination metadata."`
	PublisherConnectionStreamLimit   int64         `name:"publisher-connection-stream-limit" env:"TNLD_PUBLISHER_CONNECTION_STREAM_LIMIT" default:"-1" help:"Maximum incoming streams per publisher connection, for both QUIC and WSS (default: relay stream capacity, up to 4096)."`
	QUICIdleTimeout                  time.Duration `name:"quic-idle-timeout" env:"TNLD_QUIC_IDLE_TIMEOUT" default:"45s" help:"Publisher connection QUIC idle timeout."`
	IngressLeaseDuration             time.Duration `name:"ingress-lease-duration" env:"TNLD_INGRESS_LEASE_DURATION" default:"30s" help:"Control-owned ingress lease duration."`
	RelayLeaseDuration               time.Duration `name:"relay-lease-duration" env:"TNLD_RELAY_LEASE_DURATION" default:"30s" help:"Control-owned relay lease duration."`
	LeaseRenewalInterval             time.Duration `name:"lease-renewal-interval" env:"TNLD_LEASE_RENEWAL_INTERVAL" default:"10s" help:"Ingress and relay lease renewal interval."`
	ControlRetryInterval             time.Duration `name:"control-retry-interval" env:"TNLD_CONTROL_RETRY_INTERVAL" default:"1s" help:"Delay before retrying a transient control failure."`
	DrainTimeout                     time.Duration `name:"drain-timeout" env:"TNLD_DRAIN_TIMEOUT" default:"30s" help:"Graceful connection drain deadline."`
}

func (c Config) Validate() (retErr error) {
	defer func() {
		if retErr != nil {
			if _, typed := failure.Of(retErr); !typed {
				retErr = failure.Wrap("validate server configuration", failure.ServerConfigInvalid, retErr)
			}
		}
	}()
	if c.IngressPeerLimit < 0 {
		return errors.New("ingress peer limit must be positive")
	}
	if c.IngressRelayConnectionLimit < 0 {
		return errors.New("ingress relay connection limit must be positive")
	}
	if c.IngressPeerListen != "" {
		if _, err := net.ResolveUDPAddr("udp", c.IngressPeerListen); err != nil {
			return fmt.Errorf("invalid ingress peer listen address: %w", err)
		}
	}
	if err := c.validateIngressRTT(); err != nil {
		return err
	}
	if len(c.RelayEntrypoints) > region.MaxPreferences {
		return errors.New("too many relay entrypoints")
	}
	for id, address := range c.RelayEntrypoints {
		if !region.ID(id).Valid() {
			return errors.New("relay entrypoint needs a canonical provider:region ID")
		}
		if err := validateRelayAddress(address); err != nil {
			return err
		}
	}
	if !c.Role.RunsControl() && !c.Role.RunsIngress() && !c.Role.RunsRelay() {
		return failure.Wrap("validate server role", failure.InvalidRole, errors.New("role must be standalone, control, ingress, or relay"))
	}
	if c.Region != "" && !c.Region.Valid() {
		return region.ErrPreference
	}
	if err := c.validateHostedAdoption(); err != nil {
		return err
	}
	if c.Role.RunsControl() || c.Role.RunsIngress() {
		if _, err := c.ServicePortInventory(); err != nil {
			return err
		}
	}
	if c.RequireProxyHeader {
		if !c.Role.RunsIngress() {
			return errors.New("PROXY v2 metadata is valid only for ingress listeners")
		}
		if _, err := proxyproto.TrustedPeers(c.IngressTrustedProxies); err != nil {
			return err
		}
	}
	if c.Role.RunsControl() {
		if err := trafficlimits.ValidateDefaults(c.TrafficDefaults(), c.TrafficCeiling()); err != nil {
			return err
		}
	}
	if c.Role.RunsIngress() {
		if _, _, err := ValidateIngressTraffic(c.IngressTraffic(), c.IngressPending()); err != nil {
			return err
		}
	}
	if c.Role.RunsControl() {
		if c.ControlOutageTolerance <= 0 {
			return failure.WrapSetting("validate control outage tolerance", failure.ServerConfigInvalid,
				failure.SettingControlOutageTolerance, errors.New("control outage tolerance must be positive"))
		}
		if c.ServiceRunLeaseDuration < time.Second {
			return errors.New("service run lease duration must be at least one second")
		}
		if err := c.validateControl(); err != nil {
			return err
		}
	} else {
		if c.ControlProxyMode.NativeTLS() || c.ControlHTTPListen != "" || c.PublicControlCertificateFile != "" || c.PublicControlKeyFile != "" {
			return failure.Wrap("configure public control HTTPS", failure.ServerConfigInvalid,
				errors.New("public control HTTPS settings require control or standalone"))
		}
		if c.ServiceRunLeaseDuration != 0 && c.ServiceRunLeaseDuration != controloutage.DefaultServiceRunLease {
			return errors.New("service run lease duration is valid only for control and standalone")
		}
		if len(c.ProjectPublisherLimits) != 0 {
			return errors.New("project publisher limits are valid only for control and standalone")
		}
		if c.ControlOutageTolerance != 0 && c.ControlOutageTolerance != controloutage.DefaultTolerance {
			return failure.WrapSetting("validate control outage tolerance", failure.ServerConfigInvalid,
				failure.SettingControlOutageTolerance, errors.New("control outage tolerance is valid only for control and standalone"))
		}
		if c.CustomDomainsEnabled || c.ManagedDomainMaxMemberChildLabels != 0 {
			return errors.New("domain policy settings are valid only for control and standalone")
		}
		if c.DatabaseURL != "" {
			return errors.New("ingress and relay roles cannot receive a database URL")
		}
		if c.OIDCIssuer != "" || c.OIDCClientID != "" || c.OIDCClientSecret != "" || c.OIDCAdmissionFile != "" || len(c.InitialAdministrators) > 0 || len(c.InitialTeamOwners) > 0 || c.DefaultTeam != "" || len(c.DefaultTeamMembers) > 0 || c.ControlTLSCertificateFile != "" || c.ControlTLSPrivateKeyFile != "" {
			return errors.New("ingress and relay roles cannot receive control authentication or TLS configuration")
		}
		if err := validateControlHostname(c.ControlHostname); err != nil {
			return err
		}
		if c.PrivateControlAddress != "" {
			if err := validateDialAddress(c.PrivateControlAddress); err != nil {
				return fmt.Errorf("private control address: %w", err)
			}
		}
		if c.EmailURL != "" || c.WebhookSecret != "" || c.WebServiceSecret != "" || c.StorageKey != "" || c.StorageKeyPrevious != "" ||
			c.Route53ManagedZoneID != "" || c.Route53ServerZoneID != "" || c.Route53DelegationSetID != "" || c.NameserverDomain != "" ||
			len(c.IngressIPv4Addresses) != 0 || len(c.IngressIPv6Addresses) != 0 {
			return errors.New("ingress and relay roles cannot receive hosted, storage, or DNS provider configuration")
		}
	}
	if c.Role == RoleIngress && !validProcessID(c.IngressID) {
		return errors.New("ingress ID is required and must be canonical")
	}
	if c.Role == RoleRelay {
		if c.RelayConnectorAddress == "" {
			return errors.New("relay enrollment requires an exact process connector endpoint")
		}
		if !validProcessID(c.RelayServiceID) || !validProcessID(c.RelayID) {
			return errors.New("relay service ID and relay ID are required and must be canonical")
		}
		if err := validateRelayAddress(c.RelayAddress); err != nil {
			return err
		}
		if c.RelayConnectorAddress != "" {
			host, _, _ := net.SplitHostPort(c.RelayConnectorAddress)
			service, _, _ := net.SplitHostPort(c.RelayAddress)
			if err := naming.ValidateRelayConnectorEndpoint(c.RelayConnectorAddress, host, service); err != nil {
				return err
			}
		}
		if err := validateListenAddress(c.InternalRelayAddress); err != nil {
			return fmt.Errorf("internal relay address: %w", err)
		}
	}
	if (c.RelayTLSCertificateFile == "") != (c.RelayTLSPrivateKeyFile == "") {
		return errors.New("relay TLS certificate and private key must be configured together")
	}
	if c.Role != RoleRelay && c.Role != RoleStandalone && (c.RelayTLSCertificateFile != "" || c.RelayTLSPrivateKeyFile != "") {
		return errors.New("relay TLS overrides are valid only for relay and standalone roles")
	}
	for _, listener := range []struct {
		name    string
		setting failure.Setting
		address string
	}{
		{"metrics", failure.SettingMetricsListen, c.MetricsListen},
		{"control", failure.SettingControlListen, c.ControlListen},
		{"private control", failure.SettingPrivateControlListen, c.PrivateControlListen},
		{"ingress", failure.SettingIngressListen, c.IngressListen},
		{"ingress HTTP", failure.SettingIngressHTTPListen, c.IngressHTTPListen},
		{"relay TCP", failure.SettingRelayTCPListen, c.RelayTCPListen},
		{"relay UDP", failure.SettingRelayUDPListen, c.RelayUDPListen},
		{"internal relay", failure.SettingInternalRelayListen, c.InternalRelayListen},
		{"DNS server", failure.SettingDNSServer, c.DNSServer},
	} {
		if err := validateListenAddress(listener.address); err != nil {
			return failure.WrapSetting(failure.Operation("validate "+listener.name+" listen address"),
				failure.ServerListenAddressInvalid, listener.setting, err)
		}
	}
	if c.IngressHTTPListen != "" && (!c.Role.RunsIngress() || c.IngressHTTPConnectionLimit <= 0) {
		return failure.WrapSetting("validate HTTP redirect listener", failure.ServerConfigInvalid, failure.SettingIngressHTTPListen,
			errors.New("HTTP redirects require an ingress role and positive connection capacity"))
	}
	if c.Role.RunsIngress() && c.ClientHelloConnectionLimit <= 0 ||
		c.Role == RoleStandalone && (c.StandaloneControlConnectionLimit <= 0 || c.StandaloneRelayConnectionLimit <= 0) {
		return errors.New("ingress admission capacities must be positive")
	}
	if c.Role.RunsControl() && c.ServiceCertificateWorkers < 1 {
		return errors.New("service certificate workers must be positive")
	}
	if c.Role.RunsIngress() && c.VisitorConnectionLimit <= 0 ||
		c.Role.RunsRelay() && (c.PublisherConnectionLimit <= 0 || c.RelayStreamCapacity <= 0 || c.PublisherConnectionStreamLimit <= 0) {
		return errors.New("connection and stream capacities must be positive")
	}
	if c.Role.RunsControl() && (c.IngressLeaseDuration <= 0 || c.RelayLeaseDuration <= 0) ||
		(c.Role.RunsIngress() || c.Role.RunsRelay()) && (c.LeaseRenewalInterval <= 0 || c.ControlRetryInterval <= 0) ||
		c.DrainTimeout <= 0 || c.Role.RunsRelay() && c.QUICIdleTimeout <= 0 {
		return errors.New("lease, transport, or drain timing is invalid")
	}
	return c.validateCredentials()
}

// ServingRegion supplies the explicit unlocated default for embedded callers.
func (c Config) ServingRegion() region.ID {
	if c.Region == "" {
		return region.Local
	}
	return c.Region
}
