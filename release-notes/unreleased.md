# unreleased

Release preparation, compatibility changes, and upgrade steps are recorded in
[0.2.0-rc.9](v0.2.0-rc.9.md).

## Linux capacity telemetry

Linux server processes now export host CPU and busiest-core use, I/O wait,
steal, memory pressure averages, swap and zram state, and passive capacity
evidence through the existing OpenTelemetry exporter. Available cgroup v1/v2
memory limits, CPU quotas and throttling, OOM kills, TCP listen drops and
retransmissions are reported separately from whole-host measurements.
Unavailable sources remain absent; they do not become zero or gate readiness.

Capacity evidence retains brief pressure events and breaks idle continuity
after a busy sample or sampling gap. Deployment identity comes from explicit
OpenTelemetry resource configuration, not cloud metadata lookups. No AWS scaling
policy or classic custom-metric publication is added to `tnld`.

## portable telemetry and deployment labels

Root traces now use OpenTelemetry's default W3C trace IDs rather than an
X-Ray-specific timestamp prefix. Incoming trace IDs and parent-child
relationships are unchanged.

Publisher deployment reports accept self-reported provider labels such as `aws`,
`fly`, `hetzner`, and `local`: 1-32 lowercase letters, digits, and hyphens, starting
with a letter and ending with a letter or digit. Reports remain signed metadata,
not proof of cloud identity or permission.

## strict relay and private control TLS

Relay WSS and private control HTTPS now require TLS 1.3 with
`X25519MLKEM768`. QUIC, internal forwarding, and inner connector sessions retain
the same hybrid requirement. Strict connections no longer resume TLS sessions;
each connection establishes fresh hybrid keys.

This is an owner-approved default change to protect recorded credentials and
traffic against future quantum decryption. Operators can explicitly permit
classical key agreement on public relay WSS with
`--allow-classical-relay-tls`, `TNLD_ALLOW_CLASSICAL_RELAY_TLS=true`, or
`tnld.allow_classical_relay_tls: true`. Hybrid remains preferred. The exception
does not permit plaintext, disable certificate verification, or change QUIC,
internal forwarding, inner connector encryption, or visitor and target policy.

The pinned local workerd needs this exception to connect or publish through
relays. Deployed Cloudflare Workers and Chrome can negotiate hybrid WSS without
it; full deployment qualification remains separate from this capability check.

Upgrade ingress, relay, publisher, and connector binaries together. Keep the
database, storage key, and client state; this change adds no migration. Public
control HTTPS still depends on its deployment proxy, and visitor and target TLS
retain their separate policies. No hosted deployment or MFA change is included
in this step.
