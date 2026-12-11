# failure hypotheses

These checks follow the rc.10 failures. The first diagnostic baseline was
`origin/main` at `77236b025`. Native serving and browser assets remain pinned
rc.10. The cold-read Worker fix below was subsequently deployed alone; the
bounded recovery change is not deployed. The initial comparison found unchanged
ingress, relay, stream-copy and publisher stream implementations, with later
TLS-policy changes in their callers.

## cold reads overlook newly learned peers

The failed historical reader verified HTML, then waited for script headers until
its remaining 5,735 ms expired. Its Worker record is unavailable. That does not
identify which upstream operation stalled.

The proxy has a reproducible gap that can produce this symptom:

```text
reader              cold Worker             publisher A       publisher B
  |-- app.js ----------->|                       |                 |
  |                      |-- asset ------------>| silent          |
  |                      |-- background discovery --------------->|
  |                      |<--------------------- learns B ---------|
  |                      |                       |                 |
  |                      | first read retains its original         |
  |                      | "no alternative known" decision          |
  |-- reader deadline ---|                       |                 |
```

The regression learns healthy peers 100 ms after starting a silent shared-host
read. Before the fix it still has only one asset attempt at two seconds. Its
six-second read allowance exceeds the reader's remaining budget. The fix checks
for peers after two seconds even if none was known initially.

It retains the three-attempt ceiling, at most two simultaneous asset reads,
the original header/read/search budgets, complete-file verification and joined
cancellation. A sole host keeps its original read allowance. The timer alone
does not make a new request when no alternative exists.

This is a tested defect and focused fix, not proof of the historical cause:
that Worker could have had a warm roster, and the initiating network fault
remains unexplained.

## a shared address is not a distinct publisher

A later two-publisher check deliberately paused the seed while its service run
remained routable. HTML verified from the volunteer in about 2.4 seconds, but the
following script exhausted the rest of the unchanged six-second page budget.
Its recovered Worker trace shows:

```text
reader                 Worker             shared address    exact seed    volunteer
  |-- app.js ------------>|                      |                |           |
  |                       |-- fetch ------------>| stalled        |           |
  |                       |  two seconds         |                |           |
  |                       |-- fallback -------------------------->| paused    |
  |-- page deadline ------|                      |                |           |
```

The shared fetch's selected publisher is unknown; the exact fallback target is
the paused seed. No volunteer fetch appears in the supplied trace. Dashboard
`fetch OK` labels have unset status and no HTTP response status; they are not
successful responses. This establishes an unsuccessful fallback choice in this
check, not the cause of the historical reader failure or its initiating stall.

Recovery now has one path for immediate failure and the two-second stall:

- recheck peers learned since the read started;
- if the shared read is unidentified and two exact publishers are available,
  cancel and join it, then race both exact publishers;
- if headers identify a publisher, retain that viable read and exclude its exact
  alias from recovery;
- without an alternative, keep the sole publisher's original read allowance.

Only a complete, size-and-hash-verified copy wins. The three-attempt ceiling,
two-active-read ceiling, original read/search budgets, request cancellation and
joined cleanup remain. A deterministic whole-page regression spends 2,395 ms on
HTML in one proxy instance, then checks the script in another instance with only
3,605 ms left. It covers both candidate orders, immediate failure, silent
headers, and a stalled partial body without publisher identity.

The Worker also emits bounded `keepalive_attempt_start` records before fetching,
correlated by request ID and attempt number. Final attempts distinguish the
requested origin/run from the responding run; missing response identity stays
null. Starts remain useful if invocation cancellation prevents the final
`keepalive_read` record. They contain no request headers, bodies, or credentials.
Collectors must save records as they arrive, including on failed verification,
and report missing completions rather than discarding them during cleanup.

## client TLS readiness does not prove server admission

One replacement failure has exact ClientHello, ingress, relay and publisher
identity matches. The publisher canceled pending TLS during replacement,
before receiving an HTTP request.

`TestVisitorTLSClientReadyDoesNotPromotePendingServerHandshake` exercises the
current stream owner with real TLS 1.3. Its gate forwards ClientHello, then
accepts the client's later writes without delivering them. The client completes
its handshake and writes HTTP while the server handshake remains pending.
Cancellation retains the publisher stop cause. Upstream EOF instead retains
EOF without inventing publisher cancellation. Neither enters the HTTP frontend.

Pending-handshake drain is unchanged. Extending that guarantee needs run-owner
tests covering admission, authority expiry and bounded shutdown. Client-side
readiness alone is not an accepted-request boundary.

## a separate mid-turn reset is upstream of publisher HTTP

The matched mid-turn failure has client-side TLS readiness and HTTP send, no
caller abort, then remote end. Ingress reads `ECONNRESET` from its visitor-facing
socket; the relay's ingress stream ends; the publisher reports EOF in pending TLS.

Global Accelerator has separate client and endpoint TCP legs. An ingress-side
reset does not identify who reset the client leg. A quick client TCP connect
does not prove the endpoint leg connected.

Minute accelerator counters include successful-request teardown and cannot
match one reset to a failed request. Accelerator flow logs were disabled during
the investigation; enabling them cannot recover historical records. They also
lack TCP flags and ClientHello fingerprints.

Fast port reuse, stale TCP timestamps, network loss and teardown races remain
hypotheses. No duplicate tuple or timestamp conflict has been proved. No TCP,
source-IP-preservation, TLS, timeout, retry or serving setting is changed here.

The next observation needs to distinguish these cases, not just collect another
timeout:

| hypothesis                                        | evidence needed                                                                                                                                                    |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| client transport closes unexpectedly              | client-leg reset direction and socket error/close, tied to the same setup ID; no caller abort alone does not exclude a runtime-internal close                      |
| reused tuple encounters stale TCP state           | a new SYN on the same tuple, initial sequence/timestamps, early ACKs or resets, and the corresponding ingress-side observation                                     |
| loss or incomplete accelerator backend connection | an observed outgoing ClientHello with no matching ingress receive; client-edge ACKs do not prove backend delivery, and missing ingress logs alone are insufficient |
| ingress initiates teardown                        | an ingress-leg outgoing close/reset preceding the failure, tied to its owner/lease/close trigger rather than timestamp proximity                                   |

Runner pressure and sampled Linux conntrack counts do not establish or exclude
EC2 ENA allowance exhaustion or transient loss. Those host counters and both TCP
legs still need approved observation. The new client witness alone cannot name
which accelerator/backend participant caused a reset.

## capture the missing evidence before TLS responds

The keylog observer learns the public ClientHello random only after TLS makes
progress. A null ID does not mean no ClientHello was sent.

The socket observer now retains local/remote ports and a hash of the remote
address at TCP connection, before socket close erases them. Setup initiators
remain distinct from requests that actually used a socket.

The passive witness observes existing packets, not a replacement connection.
It retains peer aliases, ports, direction, SYN/FIN/RST flags, sequence/ACK values,
TCP timestamps, public ClientHello hashes, tuple reuse hints and capture gaps.
The client tuple matches the socket record; its early hash then matches ingress.
Explicit `tnl-probe-*` ALPN probes use a different ingress fingerprint: this
ordinary-client hash must not be used to match those probes.

### local checks

```sh
mise exec -- task js:keepalive:test
mise exec -- task js:keepalive:tcp-capture:check
```

The second command needs Docker. It uses a pinned Linux container with no external
network, a read-only filesystem, bounded memory/CPU/processes and only capture/
privilege-drop/supervision capabilities. It waits for capture readiness before
starting a real default-fetch TLS stall. The packet observer obtains the hash
while the keylog ID stays null, matches the TCP tuple and joins both observers.
It also checks deadline shutdown, the event ceiling and a broken metadata pipe.
The last two return nonzero without closing the measured fixture connection.
This proves the evidence mechanism, not the production reset's cause.

### approved live use only

The capture command needs Linux and tcpdump. It does not install them, enable
administration, provision hosts, launch publishers or change serving settings.
Review host access, peer scope and resource reserves first. Root needs `CAP_KILL`
to supervise tcpdump after its normal privilege drop; missing capability is
rejected before spawning.

Example private configuration with a documentation-only address:

```json
{
  "id": "west-runner-a",
  "interface": "eth0",
  "port": 443,
  "peers": [{ "id": "accelerator-a", "address": "192.0.2.1" }],
  "seconds": 1200,
  "maxFlows": 8192,
  "maxEvents": 2000000
}
```

```sh
mise exec -- task js:keepalive:tcp-capture \
  CONFIG=/private/reviewed-capture.json APPROVE_PASSIVE_CAPTURE=1 \
  > /private/connection-metadata.ndjson
```

Start before the workload and wait for `capture_ready`. Preserve start/end records,
not just matching packets. Stdout contains metadata, not pcap. No raw capture file,
HTTP header/body output or TLS traffic-secret output is retained. Addresses remain
in private inputs/filters and bounded in-memory keys; reports use aliases/hashes.
Hashes are correlation hints, not authentication or anonymization guarantees.

Each flow retains at most 96 initial bytes plus a 96-byte presence map. The
configured flow count is bounded and entries expire after 30 seconds idle.
Snapshots cannot exceed 256 bytes; framing chunks cannot exceed 1 MiB. Each flow
reports its first eight packet headers, including pure ACKs that a flags-only
capture would miss. It has at most 32 packet events in total, including later
SYN/FIN/RST; later ordinary data/ACK packets are deliberately not reported.
The global event limit stops capture. Output flushing
and child shutdown each have a three-second bound. Active capture is at most
20 minutes.

Missing SYNs, conflicting retransmissions, unsupported/truncated input, exhausted
flow/event limits, suppressed events, absent drop totals and kernel drops remain
incomplete evidence. IPv6 extension headers and IP fragments are not reconstructed.
Exhaustion must not alter a measured connection. `observer_closed` means the
observation ended, not that every network connection closed.

No production run or diagnostic deployment is started by these checks. Keep
unknown observations unknown; separate failures, shutdown cancellations and
capture gaps.
