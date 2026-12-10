# unreleased

Release preparation, compatibility changes, and upgrade steps are recorded in
[0.2.0-rc.10](v0.2.0-rc.10.md).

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
