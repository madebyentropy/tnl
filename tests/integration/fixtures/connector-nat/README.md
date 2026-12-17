# connector and ingress NAT lab

Run all 44 cases:

```sh
mise exec -- task go:test:integration:connector-direct:nat
```

Run one case three times:

```sh
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=easy-easy COUNT=3
```

Run one of the four CI shards:

```sh
mise exec -- task go:test:integration:connector-direct:nat SHARD=2/4
```

Run the seven focused ingress compositions with the same lab:

```sh
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=ingress
```

Select one by its full name, such as `SCENARIO=ingress-wss-postgres`.
`SCENARIO=all` and an omitted scenario still select exactly 44 connector cases.
Ingress selections also accept `SHARD` and `COUNT`.

CI runs all four shards. Each case appears once, and each still creates and
removes its own network. The shard jobs reuse the race-enabled Linux daemon
binary from the same checkout instead of compiling it four more times.
An explicit `BUILD_DIRECTORY` must pass the normal source, toolchain, platform,
instrumentation, and checksum checks; a mismatch fails rather than recompiling.

You need Docker Compose and a Linux Docker engine that allows network setup
and supports nftables, conntrack, and netem. Docker Desktop supplies the Linux
engine on macOS. The task builds Linux tests with the Go race detector.

## what runs

The lab starts control, two relays, a native connector, a native publisher,
and disposable PostgreSQL databases. Linux routers sit between the endpoints:

```text
connector -- router-a -- transit -- router-b -- publisher -- target
                           |
                      control + relays
```

The target echoes TCP messages, or serves PostgreSQL in `continuity-postgres`.
Application bytes travel through sockets, not shared files.

Control-state PostgreSQL uses a Unix socket mounted only into the infrastructure
container; its TCP listener is disabled. The separate application PostgreSQL target
still uses the publisher's TCP connection and the tested visitor path. That target
intentionally stays plaintext, with an explicit saved target exception; the lab
does not qualify database TLS.

Setup commands configure the routers and firewalls. The native processes then
run as an unprivileged user with no capabilities; the tests check `/proc` to
confirm this.

Nothing uses AWS, public DNS, or ACME. A lab-only CA supplies the
certificates through the existing supplied-certificate API. Only lab processes
receive `SSL_CERT_FILE`; your host trust store is unchanged.

## what makes a case pass

For a direct case such as `easy-easy`, the test:

1. Blocks peer UDP and exchanges application messages through a relay.
2. Allows peer UDP and waits for a direct connection.
3. Blocks both relay data paths: QUIC and WSS.
4. Exchanges more messages on the **same TCP connection**.

Packets must cross both routers in both directions during step 4. The
same-LAN case skips that router check because its packets stay on the LAN.
The IPv6 cases require IPv6 counters to advance.

For a relay case such as `hard-address--hard-address`, the test waits for
failed direct attempts while messages continue on the original connection.
Any direct connection fails the test.

With `udp-blocked`, messages must use WSS. The test also checks that the
router dropped UDP and carried TCP/TLS traffic to a relay. tnl still has
direct UDP enabled; the network, not a client setting, blocks it.

## check the network before testing tnl

Before tnl starts, independent UDP probes check each router. One socket sends
to two ports on one IP and to a second IP. A reflector reports the public
source address and replies from ports and IPs the socket has not contacted.
If the observed mapping or filtering is wrong, the case stops there.
Probe state is cleared before tnl starts.

| Profile         | Public port seen by peers                | Who can send UDP back                |
| --------------- | ---------------------------------------- | ------------------------------------ |
| `open`          | Same as the local port                   | Any peer                             |
| `easy-strict`   | Same port for every destination          | Only the exact IP and port contacted |
| `easy-address`  | Same as the local port                   | Any port on a contacted IP           |
| `hard-address`  | Changes with the destination IP          | Only the exact IP and port contacted |
| `hard-endpoint` | Changes with the destination IP and port | Only the exact IP and port contacted |
| `relay-only`    | Same port for every destination          | Only lab infrastructure              |
| `udp-blocked`   | No UDP gets through                      | Nobody, even on an existing flow     |

These are controlled rules, not copies of particular routers. For example,
`hard-endpoint` uses even versus odd destination ports to choose its mapping.
Probes and tnl packets follow the same rules.

## which pairs must work directly

The first profile in a case name is the connector; the second is the publisher.
For example:

```sh
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=easy-address--hard-address
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=hard-address--easy-address
```

Pairs with different profiles run in both directions. The two baseline case
names are `open-open` and `easy-easy`; `easy-easy` uses `easy-strict` on both sides.

| Profiles                                           | Required path |
| -------------------------------------------------- | ------------- |
| `open` + `open`                                    | Direct        |
| `open` + `easy-strict`                             | Direct        |
| `open` + `hard-address` or `hard-endpoint`         | Direct        |
| `easy-strict` + `easy-strict`                      | Direct        |
| `easy-address` + `hard-address` or `hard-endpoint` | Direct        |
| `easy-strict` + `hard-address` or `hard-endpoint`  | Relay         |
| Any two hard profiles, including the same profile  | Relay         |
| `relay-only` + `easy-strict`                       | Relay         |
| `udp-blocked` + `easy-strict`                      | WSS relay     |

Hard NAT alone does not mean direct must fail. An `open` peer accepts the hard
side's packets and learns its actual source port. An `easy-address` peer also
accepts that port once it has contacted the IP. An `easy-strict` peer rejects
packets from a different port.

The relay rows are required results, not skips. A failed direct attempt alone
does not pass: application messages must still get through.

## change the network without reconnecting the application

Each TCP case sends numbered messages over one connection and checks every
reply. It never reconnects after a fault.

The original 36 traversal cases use `prefer-direct` to check their required
direct path independently of quality. `continuity-block-auto` and
`continuity-postgres-auto` repeat failure recovery with the default policy.

| Case                    | Change                                                                | Required result                                           |
| ----------------------- | --------------------------------------------------------------------- | --------------------------------------------------------- |
| `continuity-block`      | Block peer UDP, then allow it again                                   | Relay carries messages during the block; direct returns   |
| `continuity-mapping`    | Replace the connector's public UDP mapping                            | A fresh direct path carries messages                      |
| `continuity-conntrack`  | Clear the connector router's connection-tracking state                | Messages continue; direct works afterward                 |
| `continuity-idle`       | Send no application data for 35 seconds, with a 15-second UDP timeout | Consent traffic keeps direct ready; no new direct setup   |
| `continuity-impairment` | Add delay, loss, reordering, and MTU 1280                             | Messages continue; direct still works with relays blocked |
| `continuity-postgres`   | Block and restore peer UDP, then replace its mapping                  | The same database session and transaction survive         |

The PostgreSQL case starts a transaction and creates a temporary table. After
each change it inserts a row and checks the backend PID, transaction ID, row
count, and session settings. It commits at the end and reads the temporary
table again.

## select a reachable path by quality

`quality-delay-auto`, `quality-loss-auto`, and `quality-postgres-auto` start
direct, then impair only peer UDP. Relay UDP and control remain unshaped.
Automatic selection must move traffic to a relay while the original TCP
connection or PostgreSQL transaction keeps working.

Each also runs with a `-prefer-direct` suffix. That mode must stay direct
during the delay impairment. Under loss, it must resume healthy direct delivery
while the impairment is still present. The delay cases require both modes to
use the existing direct carrier when relays are withheld, without another
connectivity attempt.

Finally, the lab removes peer impairment and delays relay UDP instead.
Automatic selection must return to direct on the same application session.
These are small request/reply checks, not bandwidth measurements.
The loss case leaves STUN consent checks unshaped so it tests a degraded
packet path, not a consent timeout. The separate loss and consent suites keep
their failure-recovery assertions.

```sh
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=quality-postgres-auto
```

```sh
mise exec -- task go:test:integration:connector-direct:nat SCENARIO=continuity-postgres
```

## public ingress compositions

The ingress cases run ingress and its public visitor in the connector-side
namespace. The existing routers, preflight probes, two relays, publisher, and
databases are reused. No connector carries the public visitor's traffic.

```sh
mise exec -- task go:test:integration:ingress-peer:nat
mise exec -- task go:test:integration:ingress-peer:nat SCENARIO=ingress-wss-postgres
```

These seven cases are separate from the unchanged 44-case connector inventory.
CI uses two ingress shards and four connector shards. Ingress registers before
the public publication becomes ready. Relay forwarding uses TCP and UDP 8444
across the lab network; faults cover it as well as publisher transport on 8443.

```text
visitor -- ingress -- router-a -- transit -- router-b -- publisher -- target
                                    |
                               control + relays
```

The visitor enters the existing public-admission fixture with source
`192.0.2.44`. It verifies the publisher's service certificate over TLS.
HTTP cases retain one upgrade and one target socket; the target checks that
`X-Forwarded-For` contains the admitted visitor source. Numbered random
request/reply messages continue across each fault.

| Case                            | Required result                                                                                                                                                         |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ingress-http-default-auto`     | Default path selection; direct-only traffic, relay fallback, and direct recovery retain the HTTP upgrade                                                                |
| `ingress-quality-auto`          | Peer delay moves traffic to relay; delaying relay instead restores direct                                                                                               |
| `ingress-quality-prefer-direct` | Reachable direct remains selected under the same peer delay                                                                                                             |
| `ingress-mapping`               | Replacing ingress's UDP mapping establishes fresh direct connectivity on the original visitor                                                                           |
| `ingress-relay-recovery`        | With direct blocked, relay A, relay B, and restored relay A each carry the original upgrade                                                                             |
| `ingress-wss-http`              | Both UDP-blocked endpoints use WSS, preserve the visitor source, and retain the upgrade through relay recovery                                                          |
| `ingress-wss-postgres`          | Both UDP-blocked endpoints use WSS; one PostgreSQL backend, transaction, temporary table, and settings survive relay recovery; device revocation closes that connection |

Relay recovery blocks both QUIC and WSS to one relay at a time, in both
directions, while leaving control reachable. Fresh application replies must
arrive through the remaining relay. UDP-blocked cases retain direct discovery
and normal transport selection; both routers must record real UDP drops and
TCP/TLS relay traffic, and both publisher connection slots must report WSS.

Default-auto cases leave the policy unset. Where an assertion requires direct
recovery, the existing quality fault makes relay UDP slower than direct.
The tests do not require auto to abandon an equally healthy relay.

The left-side observations remain named `connector.connectivity` so both
compositions use the same path assertions and evidence format. In ingress
cases they come from the ingress forwarder. The scenario manifest includes
`Ingress: true`; `ingress.admission` records the checked public peer admission
and visitor source. HTTP targets also save that source in `ingress.source`.

## other network layouts

Each layout also gets an independent peer-to-peer UDP check before tnl starts.

| Case             | Network                                                               | Required path       |
| ---------------- | --------------------------------------------------------------------- | ------------------- |
| `lan`            | Both endpoints on one LAN                                             | Direct over the LAN |
| `nested`         | Connector behind two layers of easy NAT                               | Direct              |
| `hairpin`        | Separate LANs share an outer NAT that loops packets back between them | Direct              |
| `no-hairpin`     | Same layout, but the outer NAT does not loop packets back             | Relay               |
| `ipv6`           | Routed IPv6 through stateful firewalls, without NAT                   | Direct over IPv6    |
| `ipv6-blackhole` | IPv6 works; IPv4 peer packets are dropped                             | Direct over IPv6    |

`no-hairpin` blocks private and IPv6 shortcuts. It must stay relayed, not find
an unintended path around the router.

## nightly network changes

```sh
mise exec -- task go:test:integration:network-nightly
mise exec -- task go:test:integration:network-nightly SCENARIO=nightly-postgres-mixed SEED=729184
mise exec -- task go:test:integration:network-nightly REPLAY=path/to/trace.json
```

The single-session cases keep one TCP connection (`connector`), HTTP upgrade
(`ingress`), or PostgreSQL transaction (`postgres`) open throughout the changes.

| Case                                                                         | Changes                                                                                                                                                                                                                                                           |
| ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nightly-postgres-handoff`                                                   | Switch the connector to a second interface, default route, and NAT address, then back. With direct UDP blocked, both relay addresses must see each new source. Check the original transaction for 35 seconds on each uplink, restore direct delivery, and commit. |
| `nightly-connector-mtu`, `nightly-ingress-mtu`                               | Silently drop peer UDP packets larger than 1280 IP bytes, first going to the publisher and then coming back. Require actual drops and large echoes with both relays blocked.                                                                                      |
| `nightly-connector-ladder`, `nightly-ingress-ladder`                         | Apply nine profiles for ten seconds each. Each router shapes outgoing peer UDP independently. The lab checks both queues for traffic, then clears the impairment and proves direct delivery.                                                                      |
| `nightly-connector-mixed`, `nightly-ingress-mixed`, `nightly-postgres-mixed` | Shuffle eight profiles, vary their duration and packet loss seeds, and switch between relay A alone and relay B alone mid-sequence.                                                                                                                               |

The profiles vary upload and download rates, delay, jitter, queue size, and
burst loss. They leave control and relays unshaped so a degraded direct path
can give way to a relay. The Linux engine needs netem seed support.

Use `SUITE=mobility` to switch uplinks twice during a PostgreSQL transaction
under one-way peer loss and limited capacity. `SUITE=degradation` adds delay,
burst loss, duplication, reordering and capacity limits in seeded order over
a directional MTU cut. `SUITE=composed` also cuts one direction, loses one
relay, restores it before changing source IP, then returns home. These three
suites shape all uplink UDP, including relay traffic. Each change records
the resulting state. Check `step-*-rules.json` for individual drop counters.

`SUITE=concurrent` shares one TCP service across a PostgreSQL transaction,
an HTTP upgrade and a stream of numbered 32 KiB echoes. The local target
separates the three protocols. The connector switches access networks
behind one NAT address. All three must progress on both uplinks,
with a slow upload, and through relay loss. Closing the bulk stream during
fallback must leave the upgrade and transaction usable. See `Workloads` in
`timeline.json` for cumulative progress and reply times.

`SCENARIO=nightly-concurrent-rebind` also changes the public source IP of
the three streams while keeping the control connection on the original
interface. This is a manual reproducer: the transaction has closed during
the switch. The scheduled mobility cases check source changes separately.

`SUITE=regional` registers two ingress processes and two relay services in
two regions. It cuts both relay paths while direct delivery works, isolates
control from the publisher and ingress, then cuts one direction of each
relay path separately. It isolates ingress A and stops relay A together.
Ingress B must keep its original visitor and admit another through relay B.
After restoration, both ingress processes must regain two healthy carriers,
and the original visitors must still exchange data. `regional.json` records
the partition drops, surviving relay and new relay run ID.

`SUITE=ip-family` changes the connector, the publisher, then both together
in separate labs. Select one with `SCENARIO=nightly-ip-family-connector`,
`nightly-ip-family-publisher` or `nightly-ip-family-both`. Both relay names
and control have fixed IPv4 and IPv6 addresses.

```text
IPv4 only --> both families --> IPv6 only --> 2s gap --> IPv4 only
                                                            |
both families <-- broken IPv6 peer path <-- broken IPv4 peer path
```

During overlap, IPv4 UDP still works while control reconnects over IPv6.
On the return trip the router resets IPv6 TCP connections, drops IPv6 UDP
and blocks IPv4 for two seconds. Once traffic resumes, the lab removes the
IPv6 address. The relay QUIC idle timeout is four seconds so lost publisher
connections can expire before the retained session's 30-second deadline.

The same TCP connection must carry ordered echoes after each change. On a
network switch, writes resume when control activates the new binding. The
first reply must arrive within 30 seconds of the switch, including that wait.
The broken-family cases keep both routes, silently drop peer UDP for just
one family and keep sending echoes throughout the fault. With the relays
blocked, large packets must cross both routers in both directions on the
expected family. With direct delivery blocked, the moving endpoint must
use the IPv6 relay address and then return to IPv4. See `connector.log`
for the before and after counters.

`SCENARIO=nightly-ip-family-inflight` withdraws IPv4 without resetting
the publisher's pooled TCP connections first. It sends the next echo
immediately, with the same 30-second recovery budget. This manual case
has returned EOF while the publisher was replacing both relay connections.

By default, randomized cases use seed `729184`. On the full campaign `SEED` adds
a second sequence for each workload. On a single mixed case it selects just
that seed. CI uses the GitHub run ID, so a rerun keeps the same sequence.

Look in `bench-results/network-nightly` or the 30-day `network-results-<attempt>`
artifact. `trace.json` records the steps, durations, queue settings and seeds
before startup. Replay uses those values even if the generator changes. Kernel
scheduling and actual packet timing can vary. `timeline.json` records each
interval's start, verified exchanges, last reply, time to first reply and longest exchange in nanoseconds,
and the last observed paths on both sides. Queue snapshots use zero-based step
numbers. The campaign continues after a failed case and reports all failures.

To explore shorter outages and one-way failures in virtual time, run:

```sh
mise exec -- task go:test:fuzz PACKAGES=./internal/transport/peer FUZZ='^FuzzPeerNetworkChanges$' TIME=2m
```

The Go fuzzer changes the two directions of each relay and direct path between
two in-memory peer endpoints. It checks probe expiry and packet delivery after
the network settles. `FuzzPeerPathSelection`, `FuzzPeerPacketDelivery` and
`FuzzPeerIdleRecovery` cover consent, carrier replacement, packet ordering and
QUIC idle loss. `FuzzConnectorRebindRecovery` and `FuzzRelayRecoveryAuthority`
check late replies and admission against their owners' deadlines. Go saves
failing inputs separately from Linux lab traces.

## when a case fails

The task prints the case name and the time spent starting the containers,
configuring the network, probing it, starting tnl, exchanging application data,
and cleaning up. Each results directory also contains those times in
`timings.json`. Image-build time and total run time appear in the task output.
`RESULTS` changes the parent directory; the default is `bench-results/connector-nat`.

Results include the probe observations, capped process logs, addresses, routes,
firewall counters, UDP connection-tracking entries, and traffic-shaping stats.
They do not include credentials, certificates, or packet keys.

Cleanup stops the connector (or ingress and its visitor), then the publisher,
then control and relays.
It waits for their workers and removes the containers, networks, database
storage, and private files.

## what this does not prove

This tests tnl's existing STUN/ICE behavior on these Linux networks. It keeps
the loopback tests and changes no production traversal code.

It does not test router brands, Wi-Fi roaming, every multi-interface layout,
or non-Linux host firewalls. It adds no router programming, port guessing,
raw-packet/BPF workaround, or extra relay tier. These cases do not measure
real-world direct-connection success rates.
