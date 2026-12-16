# Protected records for the packet switch

**Proposal for independent review.** These are four separate decisions.
The [switch](AUTHORIZED_SWITCH.md) can run with today's records. The
measurements below use fixed-size buffers and a trace of real packet
lengths and group sizes. They do not exercise a new protocol on the wire.

## What must each proof establish?

| Evidence                                                           | Who can verify it                                | What would go missing without it                                                                                    |
| ------------------------------------------------------------------ | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------- |
| Publisher authentication, hybrid TLS and the inner QUIC connection | Endpoints                                        | Confidential streams to the intended peer, ordered delivery and transport recovery                                  |
| Endpoint tag                                                       | Endpoints only                                   | Evidence independent of the relay for the binding, sender, path, kind, sequence, layout and bytes, including probes |
| Direct attempt tag                                                 | Nominated endpoints                              | Binding to this authenticated signaling exchange, even if a later attempt uses the same address                     |
| Registration tag                                                   | Holders of the delivery key, including the relay | Binding to this delivery identifier, generation, mode and complete signed frame on a shared transport               |
| UDP authenticated encryption                                       | The two ends of one relay leg                    | Confidentiality, integrity and fresh record numbers for this direction on this hybrid management connection         |
| WSS and its framed stream                                          | The two ends of one reliable leg                 | Protected ordered bytes; separate registration checks still distinguish peers and frame boundaries                  |

None of these proves current permission. A cryptographically valid packet
can be late, duplicated, on the wrong source, or for a replaced registration.
The receiver must check all four. Consent comes from authenticated
connectivity checks, never from the presence of data.

The endpoint proof is especially important. The relay can make a delivery
tag and encrypt a new outgoing record. It must remain unable to make the
endpoint accept different data, a different path, or a forged probe reply.
The service peer's inner binding stays at 1 through repairs; the delivery
generation follows the carrier revision. A connector may change its
binding and delivery key while keeping QUIC alive. Keep those lifetimes
distinct.

## 1. Direct: authenticate the endpoint tag on the nominated attempt

Today the two ends hash the full payload four times. Keep the endpoint
tag over the canonical inner frame. Ask whether the separate attempt
proof can cover its own versioned header and that fixed-size endpoint
tag. The receiver must still verify **both** proofs against the same
immutable bytes before enqueue, replay updates, health or accounting.
Check the exact nominated source, generation, attempt, direction and path.
Bind the attempt key to the authenticated offer, answer and binding.

Review whether this composition retains the guarantees of two full
proofs, including disclosure of only the attempt key and substitution of
a different frame with a copied tag. A single proof using only that key
loses the independent endpoint check. Its cost is a comparison point.

Raw QUIC would cost zero extra hashes. It is not a substitute here.
Stock quic-go authenticates after the socket hands it bytes. It does not
attest tnl's nominated attempt, signed slot or probe kind before that
handoff. A connection ID is a lookup hint. Keep independent direct path
proofs and separate binding, consent, health and size checks.

## 2. Relay UDP: authenticate the registration while opening a leg

Today a matching UDP path pays for three delivery hashes: the sender
creates a tag, the relay checks it and the recipient checks it again.
The relay forwards the original envelope inside fresh encryption. A
changed registration or a different transport needs a new envelope.

Could one directional authenticated-encryption operation at each end of
each UDP leg prove possession of **both** the hybrid TLS exporter and the
registration secret? That leaves two endpoint hashes and four seal/open
operations across the path. A relay opens once, checks current authority
and replay, and seals once. It neither decrypts QUIC nor signs as an
endpoint.

The proposed key scope is one transport instance, installation, direction
and key epoch. Use separate domains for version, mode, roles, slot, pair,
generation and direction. Require fresh key material on reconnect or
replacement. A renewal with unchanged scope must not reset counters. A
reviewed construction must specify canonical encoding, derivation, key
confirmation and destruction, including how the two secrets contribute.

Budget 44 bytes for today's UDP protection plus eight for a private
registration selector. A receiver needs a bounded lookup before opening
the record. A stable visible selector would expose which packets share
a peer on a multiplexed connection. An encrypted selector inside the
same ciphertext cannot select the opening key. The cost model charges
one extra AES block per boundary for hiding it. **Selector privacy and
key selection are unresolved.** A selector must never grant permission,
allocate a registration, advance replay or require trial opens.

Keep a single writer per direction. Retain the current monotonically
increasing leg number across key changes and failed writes, rotation every
2²⁰ records, exclusive limit 2⁵² and 256-record receive history. Keep the
number independent of peer sequences. Only authenticated input may
advance the high-water mark or switch epochs. Bound reordering across a
rotation and reject retired keys. Review nonce uniqueness and aggregate
key-use bounds across all registrations, including failed opens, restarts
and partial writes. Do not combine two legs' keys or forward identical
ciphertext: the legs have different permissions, destinations and privacy
requirements.

An independent reviewer must check the change from forwarding the original
registration proof to replacing it at the relay. What evidence does the
recipient lose under compromise of a single key, a sibling registration,
or the relay? If equivalent evidence, privacy and bounded lookup cannot
all be shown, keep the separate registration tag. WSS retains its
authenticated introduction, bounded frames, mode-specific proof and TLS.
On mixed paths, validate and terminate only the incoming leg protection;
produce exactly the negotiated outgoing protection. Never change the
endpoint-authenticated bytes.

## 3. Small paths: split the ready bytes, not each packet separately

One 1,200-byte QUIC packet costs 1,306 bytes direct or 1,358 bytes per
relay UDP leg today. Even the proposed 52-byte leg budget needs 1,309
bytes with a 57-byte endpoint header and tag. A 1,232-byte ceiling leaves
just 32 bytes beyond QUIC: the endpoint tag alone uses all of it. The
small-path test allows **1,200**. Keep authenticated size discovery and
the whole-packet path when both legs support it.

Today four full packets need eight datagrams per leg on a small path.
Putting all four tails in one datagram saves three sends but can lose
four QUIC packets at once. Instead, take the one to four full packets
already in a single send plan. Divide their bytes in order into one more
equal-size record than there are packets. Call each record a cell.

```text
four QUIC packets:       A 1200       B 1200       C 1200       D 1200

cell                     0         1         2         3         4
payload                 A960   A240 B720 B480 C480 C720 D240   D960
packet completed         -         A         B         C         D
```

For `n = 1, 2, 3, 4` each payload is `1200 × n / (n + 1)` bytes:
600, 800, 900 or 960. With today's 158 bytes of overhead per cell the
largest UDP payload is 1,118 bytes. It also fits the WSS frame budget.
One lost cell affects at most two packets. Each packet still needs two
cells, so fewer sends do **not** imply a lower packet loss probability.
Measure correlated loss and time to first completed packet.

- Use only one path, kind, binding epoch, source and destination revision
  per plan. No waiting, padding, cross-plan state or mixing of probes.
  Keep short packets independent and send a lone packet immediately.
- Reserve `n` consecutive peer sequences. Authenticate the base sequence,
  `n`, cell index, layout version, direction, path, binding, kind and
  complete cell bytes with an endpoint-only tag. The 25-byte header is a
  budget: fixed full-packet size makes the ranges implicit. The current
  fixed-stride parser cannot interpret this layout. Require a distinct
  encoding and reject invalid lengths, sequence overflow and ambiguity.
- A relay can derive the one or two ranges for replay and accounting
  without reassembly. Validate all touched positions before committing
  either. Keep the 64-sequence history with exact revisions, fragment
  masks and layout identity; a whole packet consumes both positions.
  Never merge an old piece into a new plan. Only the endpoints assemble
  authenticated ranges and release complete packets, including out of
  order. No group-wide wait or retry.
- Charge both pieces of a shared cell against queue and scheduling
  budgets. Reserve credits in strict registration rotation, never borrow
  a sibling's turn. Submit a cell only once it has its credits. A physical
  prefix of three cells in the example accounts for 2,880 payload bytes
  and can complete A and B. Never credit all of C, replay its first 480
  bytes or move the remainder to another circuit. Charge one actual header
  per cell. Keep verified application bytes separate from transmitted bytes.

### Trace and cost experiments

Three verified duplex GiB on the small path produced **2,753,941**
full-size packets in 798,498 plans before queue admission. Plan counts
for one through four packets were 129,575 / 15,275 / 20,776 / 632,872.
So 91.9% of these packets were already available in groups of four.
Replaying those sizes reduces planned records per leg from 5,507,882 to
3,552,439 (35.5%). This excludes short packets, drops and any change to
QUIC's loss response. It is not an observed reduction in socket traffic.

Two layout models used the same plans. Keeping two independent endpoint
tags in a middle cell and adjusting the cut points saves 4.7% of UDP
payload bytes before extra framing. One tag per equal cell saves 7.4%.
Each model reconstructed deterministic bytes across 152 arrival orders
with duplicates, 718 single-loss cases and 18 accepted prefixes. These
checks cover the geometry, not authentication, concurrent retirement or
the behavior of a real lossy network.

Linux ARM64, Go 1.27.5, one Go CPU. Median of seven 300 ms samples.
Time in microseconds for **four** ready packets, summing both endpoints
and both relay legs where applicable. The model runs Go HMAC-SHA256 and
the existing AES-256-GCM record writer and reader with preallocated
buffers. It verifies the tags and relayed bytes. It excludes key setup,
new encodings, network, queues, policy, QUIC, TLS streams and reassembly.

| Work for four 1,200-byte packets                      |    µs | Reduction from same path today |
| ----------------------------------------------------- | ----: | -----------------------------: |
| Direct today                                          |  8.58 |                              — |
| Direct, short attempt proof                           |  5.32 |                            38% |
| Direct, one proof as a cost bound                     |  4.20 |                            51% |
| Whole relay today                                     | 14.36 |                              — |
| Whole relay, registration-bound leg                   |  8.18 |                            43% |
| Small relay today                                     | 18.59 |                              — |
| Small relay, five records with eight endpoint tags    | 17.03 |                             8% |
| Small relay, five equal cells with five endpoint tags | 15.39 |                            17% |
| Small relay, registration-bound legs only             |  9.76 |                            47% |
| Small relay, equal cells and registration-bound legs  |  8.07 |                            57% |

Four 64-byte packets took 2.49 µs direct and 4.65 µs through the relay.
The one-proof direct bound took 1.17 µs and the registration-bound relay
model took 2.36 µs. No variant allocated per iteration. Charging the cost
of a cryptographic operation does not show that a secure replacement
exists. The combined cell and whole-leg models are close enough to treat
their cost as similar.

## 4. WSS: carry a whole packet in one frame

Today a 1,200-byte packet takes two frames. Each pays two bytes for
length, 57 for the endpoint and 57 for delivery. Before yamux, WebSocket
and TLS, that is 1,116 + 316 = 1,432 bytes on each leg. A whole frame
would cost 1,316 bytes: 8.1% fewer bytes and one less frame to verify
and assemble. This is a size calculation, not measured throughput.

Review a distinct, authenticated whole-packet capability. Keep the
two-byte length, stream delivery domain and independent endpoint proof.
Allow a body up to 1,314 bytes only for a complete data packet of at
most 1,200 bytes. Bound allocation before reading the body. Keep the
existing limits on introductions, challenges and probes. Reject an
oversized first frame, a partial whole packet or a second representation
of a sequence already consumed as fragments.

Both endpoints and both legs must agree for the exact slot and delivery
revision. A WSS leg proves nothing about a UDP leg. A mixed path also
needs authenticated size evidence for its UDP leg in that direction.
Retire the evidence with the installation. A relay cannot split an
endpoint-authenticated packet or move an unsent suffix to another path.
Review how the endpoints learn of a one-leg replacement before sending
another whole packet. Until then, keep the existing stream limit.

Test one-way and simultaneous replacements, disagreement, short writes
at each frame boundary, reordered old fragments and concurrent probes.
Compare completed packets, stall time, CPU and allocation by role with
the [batched implementation](PACKET_SWITCH_PLAN.md) using today's frames.

## Required before adoption

Review each change independently. Specify byte-exact encodings and
authenticated version and capability agreement across both endpoints
and affected legs. Keep one switching engine. Existing peers must still
work with their agreed format. Never downgrade on a failed proof, timeout
or malformed record. Never let a relay convert an endpoint layout.

Require independent cryptographic and protocol review, published test
vectors and negative fixtures, bounds and fuzz checks, mixed-version and
mixed-carrier tests, portable implementations, and the performance and
failure evidence in the switch plan. Keep each unapproved change out of
the serving path.
