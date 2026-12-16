# Endpoint packet processing

Reach **100% of matched direct QUIC** and at least **1,300 Mbit/s** of
verified aggregate duplex throughput. Report direct and relayed tnl separately.
Both must clear both bars. Compare each with the full-speed control on the same
machine in the same run.

## Where the time goes

In a Linux ARM64 Docker diagnostic, matched QUIC took 1.72 s and 18.3 CPU s,
direct tnl took 3.22 s and 24.3 CPU s, and relayed tnl took 3.58 s and
30.7 CPU s. About four fifths of the elapsed gap was already present on the
direct path. This comparison includes stream and visitor TLS work as well as
packet delivery. It cannot tell us how much each costs.

At that control's rate, each direction moves about 460,000 inner packets in
1.72 s. A stage handling eight packets has about 30 µs per turn. On 14 CPUs
the whole process has at most 24.1 CPU s. We need to both remove work and
overlap the work that remains.

## Find the first expensive boundary

Use one QUIC connection, the same stream windows, 1,200-byte inner packets,
both local TCP legs and the same target. Run 16 streams with 32 MiB in each
direction per stream. Verify all 1 GiB, both digests, half-closes and the final
reply. Keep the native control's segmentation offload. Add opt-in diagnostics
beside `TestLoadConnectorUDPStreaming`:

1. Measure native QUIC and the cost of a minimal virtual packet connection.
   Distinguish an in-memory ceiling from a path that performs socket I/O.
2. Measure a bidirectional ready-batch handoff. Count packets that actually
   take it at both ends. Check the receive side as well as submission.
3. Add real endpoint framing, authentication, replay and reassembly. Isolate
   stream work from packet work before attributing the gap to either.
4. Exercise the real role admission and lifecycle fences, nominated direct
   UDP and protected relay forwarding. Keep `prefer-direct`, `direct-batch`,
   `relay-only` (small path), `relay-small-batch` (same ceiling with native
   batching) and `relay-mtu` distinct.

Record elapsed time, CPU per GiB, allocations, loss, queue drops, batch sizes
and physical submissions. Use separate profiles to locate time spent waiting
for work, ready but unscheduled, and executing. A synthetic ceiling cannot
establish parity. Keep failed experiments and faster controls in the evidence.

## Change the unit of work

```text
inner QUIC       endpoint       socket owner       network
    |-- ready TX -->|                 |               |
    |               |-- sealed batch ->|              |
    |               |                 |-- packets --->|
    |               |                 |<-- packets ---|
    |               |<-- ready RX ----|               |
    |<-- verified --|                 |               |
```

1. Carry a bounded ready prefix through the pipeline. Transfer ownership once
   per batch, wake once and report individual physical results. Never wait for
   a batch to fill. A lone interactive packet must make progress immediately.
2. Run adjacent ready stages on the same worker where measurements justify it.
   Keep a bounded queue across a real wait, such as a socket write. Keep
   fairness between registrations and pacing under a stalled consumer. Bound
   memory and work in packets, including partial batches.
3. Test an explicit QUIC batch interface in both directions. Compare with the
   stock library before taking on a dependency change. Keep the portable
   packet connection and socket wrapper policy. A prototype must prove its
   hooks ran; remove local dependency patches after the experiment.
4. Reduce copies and repeated parsing. Keep signed bytes in their final
   buffer, transfer only exclusive ownership, and release once after the last
   reader or writer. Measure cryptographic work separately. Any change to
   protection or framing needs a protocol design and independent review.
5. If forwarding is limiting, try processing ready UDP records in one bounded
   turn through `ForwardingRegistration`. Preserve separate source and
   destination checks and a fresh encrypted record for each destination.
6. Use native batching where supported. Measure any larger, authenticated
   path sizes separately from ordinary Internet MTUs and fragmented delivery.

## When several visitors are busy

Streams on one QUIC peer share its packet queue. Separate peers can share a
publisher connection. Give each ready registration one packet per round, then
submit the rounds together on that connection. A new interactive packet waits
at most for the current physical turn and its place in the rotation. It never
waits for a batch to fill. If a registration retires during a partial write,
finish the accepted prefix and recheck only the untouched live records.

## What a protocol change would mean

Today the endpoints authenticate the inner frame, the delivery key authenticates
that frame and its registration, and each UDP leg seals a separate record. A
relay can verify delivery but cannot make an inner frame. A replacement
registration can change the delivery key while the inner session stays live.

One design question for independent review: can the UDP record authenticate
both the leg and the registration in one pass? A session-wide record key alone
would lose the separate proof of registration. A proposal would need to bind
the keys to the exact pair, revision, role, path, direction and transport, and
show how to reject cross-registration traffic, stale records and replay across
repairs. It would also need key-use bounds, downgrade protection, mixed UDP/WSS
behavior, wire fixtures, a rollout plan and a measured saving. The current
engine keeps all three checks and the existing wire format.

## What must hold at every step

- Keep one end-to-end QUIC peer, visitor TLS, hybrid handshakes, publisher
  proofs, independent inner authentication, directional AES-256-GCM records,
  replay windows and key-use limits. Never infer consent from traffic.
- Recheck current authority before reads, after successful reads, before
  writes and at relay admission and submission. Preserve immediate revocation,
  expiry, binding epochs, exact carrier revisions and the final copy fence.
- Keep authenticated size discovery, separate direct and relay health,
  independent UDP/WSS selection on each leg, and one shared publisher socket
  through fallback and recovery. Preserve portable connectors and publishers.
- Count attempts, submissions, authenticated receives, drops and probes
  independently. Verify physical traffic on both relay legs in both directions.
  Never retry an accepted prefix, replay visitor bytes or resubmit a partial
  WSS frame. A logical timeout does not retire a physical write.
- Join owned work, preserve independent failures and prove shutdown releases
  the socket. Test stalled writers, replacement, cancellation, mixed carriers,
  rebinding, recovery and competing interactive traffic.

## Decide what ships

Keep changes that improve the measured bottleneck and pass correctness,
race, integration and benchmark checks. Use the load target for isolated
Linux and Darwin diagnostics. For example:

```sh
mise exec -- task go:test:load:connector-udp \
  RUN='^TestLoadConnectorUDPStreaming$/^(direct-quic|prefer-direct|direct-batch|relay-only|relay-small-batch|relay-mtu)$/^direction=b$/^workers=16$' \
  STREAM_BYTES=33554432
```

Report absolute rates, ratios and remaining gaps in the endpoint PR above
the relay rewrite. Keep local, separated-process and dedicated reference
results distinct. Preserve suite 5 workloads, IDs, three repetitions and
the 10% budget. Qualify only on the isolated reference machine after merge.
