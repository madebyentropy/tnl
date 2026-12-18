# One relay packet transport

Replace nested QUIC datagrams and the ingress packet stream bridge together.
Keep the encrypted peer session, direct UDP, both assigned relay services and
WSS. Both sides of a relay choose their carrier independently.

```text
connector or ingress            relay                publisher
        |-- protected UDP or WSS -->|-- protected UDP or WSS -->|
        |<================ end-to-end QUIC ====================>|
        |<---------------- optional direct UDP ---------------->|
```

## Cutover decision

The owner approved a hard cutover to avoid maintaining two forwarding engines.
Old and new tunnel peers cannot interoperate. Reject mismatches during setup,
before accepting application bytes. Keep an explicit incompatible-version error.
This approval covers the tunnel transport, not saved state, client APIs, database
upgrades or a change to visitor TLS. WSS remains a supported carrier, including
for portable publishers and connectors.

Publish matching binaries and SDK bundles first. In one maintenance window stop
admissions, drain to a deadline, then replace control, ingress and relays together.
Update installed jobs, native clients and embedded runtimes, including cached
browser bundles. Verify publication, direct UDP, UDP relay, WSS and repair before
reopening admissions. Existing connections can end at the deadline. Roll back
server and clients together, preserving data, identities and credentials.
Record the break and upgrade order in the PR, release notes and operator docs.

## Implementation order

1. Keep the previous native and isolated Linux measurements as controls. Preserve
   the small-path case and the focused profiling commands. Measure the actual
   data carrier, separately from the publisher connection and from probes.
2. Version the tunnel handshake. Use authenticated management sessions for
   registration, renewal and retirement. Derive independent directional UDP
   traffic keys from the completed hybrid TLS 1.3 handshake. Bind them to the
   registration and key epoch. Authenticate the header and encrypt each record
   with AES-256-GCM. Use unique packet numbers, including for fragments, a
   bounded replay window and a hard key-use limit. Revalidate source and return
   reachability; a packet identifier alone confers no authority.
3. Use one forwarding operation for connectors and ingress. Keep role admission
   with its owner. Preserve publisher claims, exact carrier revisions, deadlines,
   visitor reservations on every eligible carrier, source metadata, audit scope,
   no replay after the first visitor byte, half-closes and joined cleanup.
   WSS carries bounded frames over authenticated TLS without needing a browser
   TLS exporter. Retain inner authentication and end-to-end QUIC on every path.
4. Dispatch on the existing sockets alongside QUIC management, STUN and ICE.
   Bound memory and packet work, pace producers, schedule peers fairly and
   preserve physical write ownership. Batch supported socket operations. Use
   fragments until a full-size round trip succeeds on the exact current path.
   Check aggregate congestion, asymmetric capacity and interactive latency.
5. Qualify both roles, mixed carriers, portable runtimes, blocked UDP, live
   fallback and recovery, relay replacement, source change, expiry, revocation
   and control loss. Require independent protocol review before release.

## Benchmarks

Use one matched target and verified payloads. Local native diagnostics use
16 streams with 32 MiB per direction each (1 GiB duplex). Compare TCP, bare
QUIC, QUIC with both local TCP legs, direct tnl and relayed tnl. Previous local
results were 1,333 Mbit/s for matched QUIC, 1,364 for direct tnl and 671 for the
optimized nested relay. Direct and relayed tnl must each reach 100% of
matched QUIC and at least 1,300 Mbit/s of verified aggregate duplex traffic.
Compare one shared QUIC connection per path, including the fastest paired
control. These are goals, not release measurements.

Run the following matrix for both connector and ingress:

| Case                      | Evidence required                                                |
| ------------------------- | ---------------------------------------------------------------- |
| Plain application control | Identical target and verified application bytes                  |
| Direct UDP                | No relay data; relay health probes still arrive                  |
| UDP / UDP                 | Protected UDP data on both legs, no direct or stream data        |
| UDP / WSS and WSS / UDP   | Named carrier on each leg, in both directions                    |
| WSS / WSS                 | Successful transfer without UDP                                  |
| Automatic                 | Prove available paths and record each direction's actual choices |
| Interruption              | Retain sockets and target state across loss and restoration      |

Count attempts, accepted submissions, authenticated receives, local drops and
probes separately. Reject missing or contradictory path evidence. Report
verified upload, download and duplex goodput at one and 16 connections, CPU
per GiB, allocations, peak memory, throttling and loss. Keep 256 B and 64 KiB
echoes at 64 offers/s, 30-second windows, 8 MiB per direction per connection,
the HTTP ladder, PostgreSQL and competing traffic. Report request, queue and
scheduled times independently. Retain every failure and every repetition.

Suite 5 keeps prior IDs and readable suite 2–4 histories. Add path correctness
to quick checks, forced relay performance to nightly and the complete matrix
to full. Preserve three reference repetitions, the 10% budget and resource
isolation. Qualify new baselines on the dedicated Linux machine without other
jobs. Keep local profiles separate. Measure campaign duration before scheduling.
Keep enforcement off until unchanged-commit repeatability is established.
