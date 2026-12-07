# unreleased

Regional cutover fixes are recorded in [0.2.0-rc.2](v0.2.0-rc.2.md).

## ingress measurement and discovery

Ingress RTT is an opt-in experimental WSS endpoint. Control advertises explicit
origins in `GET /v1/discovery`; application TLS still ends at the publisher.
Ingress measurement needs no publisher identity or service run. RTT samples are
not saved in PostgreSQL.

Discovery now uses matching `ingress_entrypoints` and `relay_entrypoints` arrays.
Both contain `{url, region}`; `region` can be `null` when an origin has no single
known region, such as anycast ingress. The URL's hostname is its TLS server name,
and an omitted port means 443.

Node, Bun, browser, and Cloudflare TypeScript entrypoints add `tnl.ingress()`.
Python adds `await tnl.ingress(control_url=...)`; Go adds
`tnl.Ingress(ctx, tnl.IngressOptions{ControlURL: ...})`. They use the caller's
runtime and return the same measurement with language-native types and cancellation.
It discovers the advertised origins, compares successful median RTTs, and
returns `{url, region, rttMs, ingressId, ingressRunId, measuredAt}` after closing
its probes. Pass `controlUrl` for self-hosting and an `AbortSignal` to cancel.
The returned origin does not reroute ordinary requests or existing connections.
No measurable candidate returns the typed `sdk.ingress_unavailable` error.

### approved discovery break

`regional_relays` and its `RegionalRelay` API model are replaced by
`relay_entrypoints` without an alias or client fallback. The repository owner
explicitly approved this break to make ingress and relay discovery symmetric,
after confirming the old field shipped in v0.2.0-rc.1 through rc.6 but not stable
v0.1.0.

Upgrade discovery consumers to read each entry's `url` and `region` instead of
`relay_address` and `tls_server_name`. The URL preserves the relay's host, port,
and TLS identity for QUIC and WSS. Rename `TNLD_REGIONAL_RELAYS` to
`TNLD_RELAY_ENTRYPOINTS`, `--regional-relay` to `--relay-entrypoint`, and
`regional_relay` to `relay_entrypoint` in server configuration. Keep the same
`provider:region=hostname:port` values. The owner also explicitly approved
removing these old operator names without aliases; old settings are rejected.
Older publishers lose automatic latency hints but can still use explicit region
preferences or normal capacity placement.

### server database upgrade

Schema 16 adds ingress certificate storage and issuance orders. Private keys
remain encrypted with the server storage key. The migration does not change
existing relay certificate tables, service records, or credentials.

For servers already on schema 15, back up PostgreSQL with its storage key, run
the new `tnld migrate` with `TNLD_DATABASE_DIRECT_URL`, then upgrade control
before ingress. Enable measurement origins only after the matching ingress
processes can serve them. A failed measurement certificate must not stop normal
service traffic.

For earlier schemas, follow the intervening release's upgrade procedure;
schema 13 still requires stopping old serving roles. Do not reset state. If
migration fails, resolve the error and retry; do not edit migration history.
After schema 16 succeeds, rc.6 can still use its existing schema 15 tables.
