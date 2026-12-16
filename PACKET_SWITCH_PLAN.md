# Keep ready packets together

The goal is **100% of matched direct QUIC and at least 1,300 Mbit/s**
of verified aggregate duplex traffic on both direct and relayed tnl.
Use one stock quic-go connection, visitor TLS and the existing hybrid
handshakes. The [baseline](AUTHORIZED_SWITCH.md) is 91.6% direct,
83.9% on whole relay UDP and 51.2% on small relay UDP.

Iroh [keeps segmented QUIC sends together across its WebSocket relay](https://github.com/n0-computer/iroh/blob/395220b7901c9457534049d3f16dc75652155199/iroh-relay/src/protos/relay.rs#L193-L277).
Use the same idea for work inside tnl. Each record retains its own
authentication, replay position, authority, deadline and accounting.
Send one packet immediately when it is the only one ready.

## 1. Give both relay listeners the same UDP reader

Dispatch protected records before handing management traffic to QUIC.
Keep one connection-ID table for ingress and the existing IP isolation
for connectors. Preserve the physical socket's source and local address
checks, discovery traffic, drain and portable fallback. Compare the
ingress listener against a clean control without the diagnostic IP cap.
Check allocation, both directions, local drops and throttling separately.

## 2. Carry ready groups through WSS

Profile allocation sites. Read the first complete frame, then drain only
complete frames already buffered, within a byte and frame budget. Retain
the first introduction and the original destination revision for every
read, including a partial tail. Group eligible writes on both legs.
Stop at a probe, revision or deadline change. Keep independent readers
and writers so a slow write cannot block the reverse direction.

## 3. Forward matching delivery bytes

Both WSS legs of an established circuit can share the same delivery
registration. Retain the verified envelope instead of recreating its tag.
Require the same mode, key, pair, generation, service binding and slot,
opposite roles and two current installations. Keep independent TLS.
Mixed carriers need a fresh delivery tag. Verify wire equality, ownership
and release on rejection, replacement, short writes and shutdown.

## 4. Install the authorized switch

Follow the [circuit design](AUTHORIZED_SWITCH.md). Resolve the destination
when opening each direction. Recheck the live grant, lease, installation
and source at dispatch and physical submission, including after waits.
Test a nonblocking handoff from the authenticated reader to the fair
writer. Keep the bounded FIFO for paced or blocking work. Never let a
newer packet overtake queued work or inherit a replacement's authority.
Count only the accepted prefix and join entered work before release.

## 5. Review record changes independently

Evaluate whole WSS frames alongside the [record proposals](SWITCH_RECORDS.md):
equal cells for small paths, shorter direct attempt proofs and
registration-bound UDP protection. One 1,200-byte packet currently costs
1,432 framed bytes on WSS. A whole frame would cost 1,316. Require
authenticated agreement on both legs, size evidence on UDP, replacement
fences and independent review before changing accepted bytes or proofs.
The isolated 38–57% savings represent about 4–7% of total CPU in the
baseline. Measure actual delivery before drawing throughput conclusions.

## 6. Bound work between turns and verify delivery

Count packets and bytes, not just batches. [noq's experiments](https://github.com/n0-computer/noq/issues/921)
show why: draining more input before transmitting can delay ACKs even
when CPU falls. Measure return traffic, queue delay, competing visitor
p95 and loss alongside throughput. Keep the existing queue limits,
registration rotation and eight-packet direct bursts.

Use the [matched workload](ENDPOINT_PERFORMANCE.md#decide-what-ships)
and all three repetitions. Check bytes, both half-closes, final reply
and EOF. Exercise direct, scalar and batched small UDP, whole UDP,
both mixed directions, WSS, outages, replacement and both WebAssembly
roles. Check signed-slot coverage and both physical relay legs separately.
Keep offered load, metric IDs, isolation and the 10% regression budget.
Report the gap after each stage. Reject gains that depend on a slower
control, a concentrated relay sample, starvation or lost accounting.
