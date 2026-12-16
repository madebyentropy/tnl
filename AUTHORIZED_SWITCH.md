# A relay that switches authorized packets

**Design for review.** Install a circuit when a peer carrier opens. Give the
relay two jobs on the data path: authenticate each incoming record against
that circuit, then submit it to the one destination the circuit allows.
Renewals and revocations change what the switch may do immediately. A
packet never opens a circuit, chooses a publisher or grants visitor access.

Keep one stock quic-go connection between the endpoints. Keep visitor TLS,
the hybrid handshakes and the existing protected records for the first
implementation. [Record proposals](SWITCH_RECORDS.md) need independent
review before implementation.

The target is **100% of matched direct QUIC and at least 1,300 Mbit/s**
of verified aggregate duplex traffic, separately for direct and relayed
tnl. The Linux baseline reaches 91.6% direct, 83.9% through a relay
with whole packets and 51.2% through a relay on a small path.

Start at the ingress-facing socket. In one diagnostic, switching to the
connector-facing reader saved 1,460 MB of relay allocations per GiB uploaded. The new
live authority check is a smaller opportunity. On small paths, first
review a layout that carries four ready packets in five datagrams instead
of eight. It keeps the existing division of trust.

## What changes

Today `ForwardingRegistration` already connects two carriers. A matching
UDP envelope moves without a payload copy. But records still travel through
a session queue, registration queue, forwarding worker and output queue.
For ingress traffic the relay also rechecks the same connection and lease
about four times per record. Bigger batches in the forwarding worker miss both
the cost before it and the cost of every record on the wire.

Make the installed entry the destination of authenticated dispatch.
Test a nonblocking handoff from the existing session reader to the fair
destination scheduler. Keep the session queue to isolate the socket reader
and the output queue to isolate the physical writer. Remove the intermediate
registration queue and forwarding wake **only** for a handoff that can
complete without waiting. Preserve a bounded consumer for a blocking stream.

```text
today    socket -> session -> registration -> forwarder -> scheduler -> writer
proposed socket -> session -> verify + switch ---------> scheduler -> writer
```

One session reader owns registration verification and ordered admission.
The direction's replay state belongs to the circuit, including across
reader replacement. Do not take a destination lock while holding a source
lock. Pin the exact entry and transfer a bounded ready prefix after releasing
the input lock. Reject a retired entry instead of looking up its successor.
When paced, park work in the existing bounded registration FIFO. Until
it drains, every later record for that entry joins the same FIFO. Transfer
the right to submit back to the reader under the same lock that observes
the FIFO empty and no submission in progress. A full destination cannot
block the reader or consume another registration's turn. Reject this
handoff if it merely shifts backpressure into drops.

## What to build

```text
connector or ingress           relay                    publisher
        |-- authenticated open -->|-- exact assignment ---->|
        |                         |<-- accept --------------|
        |<-- both legs ready -----|                         |
        |                         |                         |
        |-- protected records --->|-- fresh protection ---->|
        |<-- fresh protection ----|<-- protected records ---|
        |                         |                         |
        |<======== same end-to-end QUIC connection =========>|
```

Each assigned slot has its own circuit. Each direction can select a
different slot. The endpoints choose the path. The relay never moves a
packet to a different circuit to recover a lost carrier. A direct nomination
uses the same endpoint and bypasses the switch.

### Establish once

`internal/relay` owns installation and retirement. Keep the existing
connector claim and ingress opening paths. They validate different grants.
Both install an exact pair of directed entries in the existing forwarding
registration in `internal/transport/peer`. An entry contains:

- The authenticated incoming transport, source constraint, registration,
  sender, slot, delivery generation, record mode and permitted packet kinds.
- The exact outgoing registration and carrier revision, its writer and
  the destination's accounting owner. No destination from packet data.
- References to current authority, replay state and bounded input and output
  capacity. The transport owns its directional keys and record numbers.

At open, match the relay service, process run and lease revision, service
run, publisher connection, slot and assignment revision. For ingress, bind
the ingress run and lease revision, peer and routing authority. For a
connector, bind the claim, source and exact active delivery. Validate the
publisher's acceptance before admitting data. A prepared connector may
carry only binding challenges and replies of at most 16 bytes. A size probe
is not a binding challenge.

Keep stream setup, visitor reservations, capacity, policy and target
selection with their current owners. The relay still accounts for each
visitor reservation. A publisher rejects a visitor without its own current
authorization even on a live circuit. No new control round trip per packet.

### Keep authority live

The existing ingress check already skips opening validation. The remaining
cost comes from reconstructing a lease and proving that the registry still
maps the same identity to the same connection. Replace those reads with
three small pieces of state owned by the writers of those facts:

| Owner            | Publish on the mutation path                                                      | Check on the packet path                                            |
| ---------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| Relay controller | Serving deadline and drain cutoff for this process run and lease revision         | Same live lease; before both cutoffs                                |
| Service registry | An installation identity for this exact connection                                | Still installed and registry open                                   |
| Carrier owner    | Validated current grant, active delivery, cancellation, suspension and retirement | Same carrier and permitted kind; before grant and serving deadlines |

Publish immutable snapshots under the existing mutation locks, with a
fresh identity on every change. Invalidate the old installation before
exposing a replacement. Never recycle its identity. A renewal may replace
deadlines only for the same validated, still-live authority. A changed
assignment, source, key or revision needs a new entry. No stale timer or
late renewal may reopen a retired one.

Read the current identities, sample the clock, check the applicable
deadlines and confirm the identities again. A change during the check
requires a fresh decision. Fall back to the owning lock on contention.
Keep the final submission and copy fences. A snapshot cannot make checking
and a later socket write atomic. The writer must enter under current
authority immediately before submission; retirement stops new entries and
joins entered work. Do not hold a registry lock over I/O.

Drain refuses new reservations. Established ingress traffic may continue
only to the earlier of the grant, serving and drain cutoffs. Missing a
required cutoff fails closed. A visitor's deadline never extends a shared
grant. Connector and publisher owners still enforce their own source,
permission, run and binding deadlines. Direct delivery still needs live
consent, path health and the current binding, even if both relays disappear.

### Switch a ready run

1. `internal/transport/muxsession` owns relay socket dispatch. `peer`
   owns the endpoint's shared socket. Separate management QUIC, STUN,
   direct UDP and relay UDP before passing management packets to stock
   quic-go. Preserve socket policy, packet order, local address, source
   constraints, flags and truncation checks. Only an explicit batch-capable
   wrapper may batch.
2. Select the incoming transport, verify the source and authenticate the
   record. `peer` checks the exact registration, kind, role, slot, binding
   and live authority. Capture the destination revision at admission,
   before queueing work for that circuit.
   Retain both transport replay and cross-carrier sequence history. Only
   endpoints verify the independent inner proof.
3. Transfer owned bytes and both revision references to the destination's
   scheduler. Keep one FIFO per registration. Take one unit per ready
   registration in rotation, repeating rounds up to the physical burst
   limit. Never wait for a second packet. Only combine adjacent eligible
   runs; a common socket is not common authority.
4. Recheck source and destination after each wait and at physical entry
   for the exact proposed range. Check each deadline, cancellation, size
   proof and binding epoch. Drop stale work; retain unrelated live work.
   A matching delivery envelope can move intact. A different key or mode
   needs its own delivery proof. Always seal the next UDP leg separately.
5. The writer commits only the accepted prefix, including an accepted
   prefix returned with an error. Recheck any untouched suffix before
   submitting it. Never retry an accepted record or replay visitor bytes.
   The writer owns accounting and release until it finishes, even when a
   caller times out. Count destination submissions once, including the
   actual inner framing charge. Keep payload, wire, probe and drop counts
   distinct.
6. At the endpoint, authenticate before assembly. Deliver each complete
   packet immediately. Hold the endpoint then slot lock through the final
   copy into QUIC's buffers. Recheck the binding epoch, exact revision,
   cancellation, read deadline and direct consent for each packet.

One carrier can be replaced while the other remains live. The connector
bridge retains its publisher registration and directional replay windows;
ingress repairs replace the registration. In both cases, fence both queues,
invalidate partial assembly, interrupt waits, join entered writers and
readers, then return capacity. Preserve independent cleanup errors. The
stable QUIC peer and unaffected visitors survive an authorized repair.

### Keep the same rules on every carrier

| Boundary                         | Unit of work                                                                                                                                                      |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Connector, ingress and publisher | Already-offered QUIC segments on send; ready verified packets on receive. One shared peer and one final copy fence.                                               |
| Direct UDP                       | Keep the nominated reader and independent consent. Up to three eight-record bursts per turn. Prepare the next while writing the previous one. Recheck each burst. |
| Relay UDP on either leg          | One socket reader, bounded receive groups and up to 16 ready records per submission. Restore datagram boundaries before applying policy.                          |
| WSS on either leg                | One bounded decoder per stream. Block for the first frame only; drain complete buffered frames. Capture the revision before reading, including read-ahead bytes.  |
| Mixed UDP/WSS                    | Authenticate the incoming mode and frame the outgoing mode. Group only ready writes with the same revision and deadline. Preserve each frame boundary.            |

For WSS, recheck after opening the stream and setting deadlines. A short
write commits only complete frames. A partial frame ends that stream; never
append its suffix to a replacement. Bound read-ahead by bytes and frames.
An incomplete trailing frame cannot delay delivery of a complete one.
Preserve the first frame consumed during registration. Keep the scalar
physical adapter where native batching is unavailable, including portable
and WebAssembly runtimes. A lone record takes the same path.

Keep current limits: 64 queued endpoint sends per path, 256 endpoint inputs,
64 reassembly positions, 256 protected inputs per transport, 32 outgoing
records per registration and 256 per shared writer. Keep pacing, per-peer
fairness and existing exhaustion behavior. Count work and bytes within a
group. No larger queue to hide a slow consumer.

## What the experiments say

The earlier uninstrumented Linux ARM64 baseline (`combined1`) used one
QUIC connection, 16 streams and 32 MiB per direction per stream. Both local TCP legs and
the deterministic byte and completion checks are timed. tnl also runs
visitor TLS. Medians of three repetitions; percentages are paired within
each repetition.

| Path                     | Mbit/s | Matched | CPU s/GiB |
| ------------------------ | -----: | ------: | --------: |
| Stock direct QUIC        |  4,903 |    100% |     19.00 |
| Direct tnl               |  4,491 |   91.6% |     18.87 |
| Whole UDP relay          |  4,143 |   83.9% |     22.32 |
| Small UDP relay, batched |  2,509 |   51.2% |     34.62 |

At those rates direct needs to finish a GiB about 161 ms sooner despite
already using slightly less total CPU. Whole relay needs 321 ms and
small relay 1,672 ms. Removing work outside the slowest stage may save
CPU without saving elapsed time.

### Where batching survives

Separate Linux ARM64 diagnostics on #261 plus `2a2638640`, Go 1.27.5,
stock quic-go v0.65.0. Three repetitions of the four paths verified
12 GiB. Every relay trial covered at least 512 MiB on slot 0 upload and
slot 1 download, plus independent sends and receives on both sockets.
These are mean units per nonempty group, upload / download. The middle
columns count records, the outer columns count QUIC packets. A writer
group is a contiguous accepted run for one registration and fence, not
necessarily one system call.

| Path        |  QUIC offered |  First writer | Relay forward |  Relay writer | QUIC received |
| ----------- | ------------: | ------------: | ------------: | ------------: | ------------: |
| Direct      | 14.84 / 14.99 |   6.72 / 6.71 |             — |             — |   7.37 / 7.37 |
| Whole relay | 14.22 / 14.66 | 11.60 / 12.10 | 13.17 / 13.24 | 13.19 / 13.26 |   7.43 / 7.43 |
| Small relay |  8.75 / 10.43 |   8.50 / 8.65 | 13.32 / 12.79 | 13.55 / 13.04 |   6.61 / 6.38 |

The relay already forwards about 13 records out of 16. On the small path
it still processes two records for most data packets. Changing the unit of
protection is more promising than waiting for a larger group.

### The missing batch is before the ingress relay's forwarder

The connector-facing listener dispatches protected UDP from a batch
reader. The internal listener passes the same kind of traffic through
quic-go's `ReadNonQUICPacket` one datagram at a time. In the upload
phase the busy relay took 115,249 scalar records from ingress and still
forwarded almost 12 at a time. Looking only at forwarding hid the cost.

One `ingress-udp-udp` diagnostic per build, with identical counters, one
CPU and 512 MiB per data role. The second build selected the existing
source-bound listener for internal traffic. It groups records **and**
isolates management QUIC by source IP, so this comparison cannot separate
those effects. The test's 128-source limit is not a production setting.

| 16 streams                                       | Existing listener | Source-bound listener |
| ------------------------------------------------ | ----------------: | --------------------: |
| Upload / download / duplex, Mbit/s               | 839 / 878 / 1,131 | 1,445 / 1,050 / 1,346 |
| Upload, records per busy relay dispatch          |                 1 |                  13.0 |
| Upload, both relays allocated MB/GiB             |             1,580 |                   120 |
| Upload, publisher CPU s/GiB                      |              9.83 |                  6.12 |
| Duplex, active ingress / publisher CPU s/GiB     |       7.26 / 7.21 |           5.69 / 5.37 |
| Duplex, both relays CPU s/GiB                    |              8.81 |                  6.12 |
| Duplex, local send drops as % of attempted bytes |            0.020% |                0.299% |
| Duplex, summed CPU throttling, ms                |               584 |                   923 |

Both profiles passed correctness and fresh collection matched the saved
metrics. Upload used slot 0, download slot 1. Both relay processes sent
and received at least 149 MiB in each 16-stream duplex run. The plain TCP duplex
comparison also moved, from 2,391 to 2,934 Mbit/s. It is not the matched
QUIC control. Single-stream relay duplex went from 829 to 798 Mbit/s.
The allocation change warrants a focused implementation. Repeat without
counters and explain the increased send drops before claiming a win.

### What a live check saves

Seven 300 ms samples per case, median time for one established ingress
decision. The existing callback used 121 ns without an observed address
and 142 ns with one. Copying only the needed lease fields took 81 ns.
A model reading and rechecking live lease, grant and installation
identities took 39 ns. With three readers and two Go CPUs, aggregate
time per decision was 145 ns versus 21 ns. This is a contention test,
not individual request latency.

The model agreed with the current callback on 4,096 combinations of
deadlines, drain, replacement, closure and cancellation, including ten
allowed cases. It rejected changes forced during the clock read. Renewal,
expiry, removal and same-ID replacement also matched. The model assumes
correct publication; it does not prove concurrent production writers.

In a separated ingress duplex run, the relays made 976,300 decisions
for 244,075 forwarded records: receive, destination preparation, writer
selection and physical submission. The lease had no observed address
or internal networks. At 3.91 million checks per GiB, the uncontended
difference is about **0.32 CPU s/GiB across both relays**. It cannot by itself
remove an endpoint bottleneck.

### How much protection costs

At roughly 925,000 full packets per GiB, the [isolated record measurements](SWITCH_RECORDS.md)
put the short direct proof at about 0.75 CPU s/GiB saved and a
registration-bound whole relay at 1.43. Even granting that whole relay
saving, 22.32 falls to about 20.9, still above the control's 19.00.
For small paths the most aggressive four-packet model saves about 2.43
of 34.62 CPU seconds before counting any benefit from processing fewer
datagrams. These estimates assume full groups and exclude implementation
costs. They cannot predict goodput.

## Implementation order and stop conditions

1. **Establish a common socket path.** Give the ingress-facing listener
   the existing bounded relay dispatcher without imposing a new per-IP
   transport limit. Have the physical reader dispatch protected records
   directly and deliver management packets to one stock QUIC transport
   through a bounded virtual socket. Keep source checks, management
   connection semantics and socket ownership. Compare both directions
   against a clean build.
   Require fewer scalar dispatches and lower allocation per verified GiB;
   check shutdown, source changes, socket wrappers and portable fallback.
2. **Install the live entries.** First compare decisions with the existing
   owner under deterministic waits. Change only the decision source, then
   measure the reader-to-scheduler handoff separately. Force renewal,
   drain, expiry, revocation, suspension and replacement during each wait,
   including a partial physical write. Reject any acceptance after a fence,
   accounting disagreement, starvation, dropped independent failure or
   outstanding owner after shutdown. Keep the simpler path if reduced work
   does not survive contention with a busy sibling.
3. **Measure endpoint and stream work in parallel with protocol review.**
   On direct UDP measure time from QUIC offer to socket entry, and from
   receive to final copy. Separate CPU, runnable delay and blocked time.
   Compare `native` and `native-tls` in `TestLoadConnectorPacketPipeline`
   to price visitor TLS without changing the control. If direct receive
   handoff dominates, test transferring owned whole datagrams from the
   nominated reader to the existing endpoint input queue. Keep probes in
   order, both independent proofs, replay, consent and final copy checks.
   Reject any gain that blocks the shared socket on one endpoint.
   For WSS, measure decoder and writer groups on both
   legs, then test bounded reads and ready writes separately. Exercise
   UDP/UDP, UDP/WSS, WSS/UDP and WSS/WSS in both directions. Reject
   gains that require delaying a lone frame or moving both directions
   onto one relay.
4. **Try approved record changes individually.** Start with equal cells
   on the small path: this tests the datagram-count hypothesis without
   changing key ownership. Then compare the short direct proof and the
   registration-bound leg independently. Measure loss bursts, reordering,
   authenticated size rejection, recovery and competing-visitor p95 as
   well as verified throughput. Combine only demonstrated wins.
5. **Qualify without instrumentation.** Use the [endpoint workload](ENDPOINT_PERFORMANCE.md#decide-what-ships)
   including scalar and batched small paths, one peer and the fastest
   matched control. Verify digests, both half-closes, final replies and EOF.
   Run separated connector and ingress profiles with unchanged offered
   load and resource limits. A one-CPU role has about 6.61 CPU s/GiB at
   1,300 Mbit/s. Track each role, drops and throttling independently.
   Exercise outages, rebinding, mixed carriers, races and both WebAssembly
   roles. Keep independent signed-slot coverage and physical traffic on
   both legs in both directions. Exclude concentrated samples from split
   comparisons. Keep all three repetitions, metric IDs, historical evidence
   and the 10% regression budget. Run `task bench` on a clean committed
   candidate; qualify suite 5 on the isolated reference runner after merge.

Regroup after the socket and circuit measurements, and again before
adopting any new protected record. Report the remaining gap even if a
change clears the absolute floor.
