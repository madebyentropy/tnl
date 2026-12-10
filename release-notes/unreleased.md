# unreleased

Release preparation, compatibility changes, and upgrade steps are recorded in
[0.2.0-rc.10](v0.2.0-rc.10.md).

## visitor TLS defaults

New services, guest demos, and temporary SDK publications require hybrid visitor
TLS by default. This is part of the owner-approved post-quantum compatibility
change. Visitors without hybrid support cannot connect unless the owner selects
an explicit exception:

```sh
tnl publish 3000 --allow-classical-visitor-tls
```

The exception still prefers hybrid and requires TLS 1.3. It does not permit
plaintext or change control, relay, connector, target, or database TLS.
TLS 1.3 resumption remains available; 0-RTT stays disabled.

`--require-post-quantum` is deprecated since unreleased, not removed.
`--require-post-quantum=false` still permits classical visitors; use
`--allow-classical-visitor-tls` instead. Contradictory explicit flags are rejected.
Existing configuration/API fields remain supported: use `requirePostQuantum: false`
in TypeScript, `require_post_quantum: false` in YAML/JSON, or
`require_post_quantum=False` in Python. Go adds `AllowClassicalVisitorTLS`;
`RequirePostQuantum` is deprecated since unreleased because strict TLS is now
the default.

Migration 19 changes only the new-service database default. Existing services,
run snapshots, encrypted declarations, and credentials are not rewritten.
Metadata-only edits and exact creation retries preserve the saved policy.
Applying a full declaration without an explicit false restores strict visitor
TLS and ends an older run whose policy differs; restart publication afterward.
No database or client-state reset is needed.

## native API HTTP clients

Native control, authority, and process-enrollment HTTPS clients now default to
verified TLS 1.3 with `X25519MLKEM768`, including reconnects and HTTPS proxies.
Control uses the same policy for human OIDC discovery, token exchange, and
signing-key retrieval, and for invitation delivery. Installation-linked
telemetry also uses strict transport. External workload identity integrations
remain a separately documented provider boundary.

This is part of the owner-approved coordinated post-quantum compatibility
break. Configure hybrid-capable endpoints and trusted certificates before
upgrading. Remote plaintext proxies and custom TLS dial overrides are rejected;
an opaque Go `http.RoundTripper` cannot silently bypass the policy. Go SDK users
may supply a standard `http.Transport` with their roots, client certificates,
timeouts, and network dialer. Loopback HTTP must connect to a loopback peer.
The visitor compatibility option does not weaken any of these API connections.
No credential, database, or client-state reset is required by this transport step.

Use `tnl --allow-classical-control-tls …` or
`TNL_ALLOW_CLASSICAL_CONTROL_TLS=true` for an explicit public control/authority
exception. It defaults to `false`; an explicit flag overrides the environment.
Go publishers use `Options.AllowClassicalControlTLS`. Hybrid remains preferred,
and TLS 1.3 plus certificate and hostname verification remain required. TLS
resumption stays available; 0-RTT stays disabled.

Background processes and installed jobs retain the selected setting. It does
not weaken HTTPS proxies, private process enrollment, human OIDC, invitation
delivery, telemetry, or relay, visitor, target, and database TLS. Classical
control traffic does not have hybrid protection against future decryption.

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
the same hybrid requirement. TLS 1.3 session resumption remains available and
still requires fresh hybrid key agreement. Caller-owned session settings are
preserved; QUIC 0-RTT remains disabled.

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

## PostgreSQL hybrid TLS

Control and standalone pools and `tnld migrate` now default to verified TLS 1.3
with `X25519MLKEM768` on remote database connections, including alternate hosts
and reconnects. `sslmode=require` is strengthened to full certificate and
hostname verification. `allow`, `prefer`, and `verify-ca` are rejected.
Plaintext is limited to loopback and Unix sockets; private network addresses
are not an exception.

This is an owner-approved default change. For a classical-only provider,
explicitly set `--allow-classical-database-tls` or
`TNLD_ALLOW_CLASSICAL_DATABASE_TLS=true` on both serving and migration commands.
Serving configuration also accepts `tnld.allow_classical_database_tls: true`;
`tnld migrate` does not load serving configuration. The exception still prefers
hybrid and requires TLS 1.3, a trusted certificate, and hostname verification.
It does not permit remote plaintext or change application databases published
through tnl.

Qualify both actual provider endpoints before upgrading. Normal TLS 1.3 session
resumption remains available with the configured key agreement. Keep the
database and storage key if a connection fails; do not reset state or disable
verification. Database schema, runtime grants, storage keys, and saved data are
unchanged.
