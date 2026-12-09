# connector NAT lab

```sh
mise exec -- task go:test:integration:connector-direct:nat
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=easy-easy COUNT=3
```

The harness builds a race-enabled daemon test binary. It owns isolated Docker
networks, router rules, faults, and cleanup. Daemon tests own real control,
two relay runtimes, a native publisher, a native connector, and the application
assertions. No ingress, public DNS, ACME, or cloud account is used.
Service certificates use the existing supplied-certificate API and a lab-only
CA. `SSL_CERT_FILE` applies only to fixture processes; host trust is unchanged.

```text
connector -- router-a -- transit -- router-b -- publisher -- private target
                           |
                      control + relays
```

The endpoint containers allow network setup, but each native process drops all
capabilities and runs as an unprivileged user. A `/proc` assertion enforces this.
The private directory holds protected fixture state, certificates, and small
coordination records. Application data travels through real sockets, never
through coordination files.

## verified profiles

Each side probes from one UDP socket to two ports on one IP and a second IP.
The reflector also sends from uncontacted source ports and IPs. Preflight fails
before native startup if observed mapping or filtering differs from the profile.
Probe state and contact sets are discarded before running tnl.

| Profile         | Mapping                                             | Incoming UDP                   |
| --------------- | --------------------------------------------------- | ------------------------------ |
| `open`          | Port-preserving 1:1 translation                     | Any peer                       |
| `easy-strict`   | Same translated port per socket across destinations | Exact contacted endpoint       |
| `easy-address`  | Port-preserving across destinations                 | Contacted IP, any source port  |
| `hard-address`  | Different ports by destination IP                   | Exact contacted endpoint       |
| `hard-endpoint` | Different ports by destination IP and port          | Exact contacted endpoint       |
| `relay-only`    | Same translated port per socket                     | Only infrastructure IPs        |
| `udp-blocked`   | No usable UDP                                       | None, including existing flows |

These rules model a finite topology, not a router brand. Explicit DNAT is needed
for new source tuples in `open` and `easy-address`; relaxing a conntrack filter
alone would not implement that behavior. A bijective port transform keeps the
publisher's outer and peer sockets distinct. Destination-specific transforms
deliberately exclude accidental port guesses from negative cases. Endpoint
namespaces have disjoint ephemeral port ranges so a shared outer NAT can
preserve those mappings without collisions.
The finite `hard-endpoint` profile uses destination IP and destination-port
parity for its transforms. Both the reflector probes and real peer checks use
that same rule; no probe address or packet payload is given special behavior.
Uncontacted sources are filtered before conntrack so rejected probes cannot
reserve a tuple needed by a later outbound mapping.

## scenarios

There are 36 scenarios. Names use `<connector>--<publisher>`, except the
symmetric baseline names `open-open` and `easy-easy`. Asymmetric pairs run
in both placements. Braces below describe groups, not a selector syntax;
pass one exact name to `SCENARIO`.

| Pair                                             | Required path                                        |
| ------------------------------------------------ | ---------------------------------------------------- |
| `open-open`                                      | Direct                                               |
| `open` ↔ `easy-strict`                           | Direct                                               |
| `open` ↔ `hard-{address,endpoint}`               | Direct; learn the hard side's actual source endpoint |
| `easy-easy`                                      | Direct through coordinated hole punching             |
| `easy-address` ↔ `hard-{address,endpoint}`       | Direct through peer-reflexive discovery              |
| `easy-strict` ↔ `hard-{address,endpoint}`        | Relay                                                |
| Every pair of `hard-address` and `hard-endpoint` | Relay                                                |
| `relay-only` ↔ `easy-strict`                     | Relay despite working infrastructure UDP/STUN        |
| `udp-blocked` ↔ `easy-strict`                    | WSS relay; direct UDP remains enabled in tnl         |

### expected direct failures

The relay rows above are positive tests, not skipped tests or accepted errors.
They require completed failed traversal attempts, no direct transition, and
continued application traffic on the original connection. All-UDP blocking
also requires observed UDP drops and TCP/TLS relay traffic.

`no-hairpin` is another required relay result: both private LANs share an outer
public address, but the router does not loop packets back into the other LAN.
Private and alternative IPv6 paths must not bypass that condition.

```sh
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=easy-strict--hard-address
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=hard-endpoint--hard-endpoint
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=udp-blocked--easy-strict
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=no-hairpin
```

### changes to a live network

`continuity-block`, `continuity-mapping`, `continuity-conntrack`,
`continuity-idle`, and `continuity-impairment` retain one ordered TCP connection.
`continuity-postgres` retains a transaction, backend PID, temporary table, and
session settings through blocking, fallback, recovery, and mapping replacement.
The idle interval exceeds two real conntrack timeouts without application data.
The impairment profile uses bounded delay, loss/reordering, and MTU 1280.

### additional topologies

| Scenario         | Required result                                      |
| ---------------- | ---------------------------------------------------- |
| `lan`            | Local direct traffic, without relying on hairpinning |
| `nested`         | Direct through two layers of easy NAT                |
| `hairpin`        | Direct between separate LANs sharing one outer NAT   |
| `no-hairpin`     | Relay; no private or IPv6 shortcut                   |
| `ipv6`           | Direct IPv6 through stateful firewalls, without NAT  |
| `ipv6-blackhole` | Direct IPv6 while IPv4 peer traffic is blackholed    |

Each runs an independent peer-to-peer UDP preflight before tnl starts.

Every run first exchanges application data with peer UDP blocked at the kernel.
Direct cases then require application exchanges with both QUIC and WSS relay
data paths blocked. Router counters must advance in both directions, except for
the deliberately local same-LAN case. Negative cases wait for completed failed
attempts while the original application connection keeps progressing.
IPv6 cases require IPv6 counters and keep the IPv4 blackhole separate from
temporary faults. Routed loss is applied in router forwarding; same-LAN loss is
applied at receiver ingress, never in a native process's local `OUTPUT` path.

## evidence and limits

`RESULTS` defaults to `bench-results/connector-nat`. Each scenario retains
preflight observations, bounded test logs, routes, addresses, nftables counters,
UDP conntrack entries, and qdisc statistics. Private state, certificates, packet
keys, and credentials are never copied into artifacts.

Clients stop before publishers; publishers stop before control and relays.
Go test cleanup joins owned workers before writing the completion marker.
Containers, networks, database storage, and private files are disposable.

This tests the existing STUN/ICE engine. It does not add router programming,
port searches, raw-packet/BPF workarounds, or another relay tier. It is not a
claim of Tailscale feature parity or real-world router success rates.
In particular, Tailscale may make some router-programmable home/hard-NAT pairs
direct where tnl remains relayed. This lab does not test router brands, Wi-Fi
roaming, every multi-interface combination, or non-Linux host firewalls.
