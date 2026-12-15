# reference benchmarks

```sh
mise exec -- task bench:quick
mise exec -- task bench
mise exec -- task bench:full
mise exec -- task bench:profile PROFILE=udp-relay-only
mise exec -- task bench:test
```

Suite 5 selects from 25 fixed workloads. All use
`go:test:load:runtime`, including its publishers, fixed-offer visitors, resource
observers, fault owner, and joined shutdown. Start from a clean checkout.

| Command         | Workloads                                         | Repetitions | Result                           |
| --------------- | ------------------------------------------------- | ----------: | -------------------------------- |
| `bench:quick`   | `web32`, `udp-auto`, `ingress-udp-udp`            |           1 | 121 measurements in `quick.json` |
| `bench`         | Quick plus `web256`, `postgres`, `udp-relay-only` |           3 | 202 measurements in `run.json`   |
| `bench:full`    | All 25 below                                      |           3 | 848 measurements in `run.json`   |
| `bench:profile` | One named workload                                |           1 | `profile.json`                   |

The required PR load check runs `bench:quick` on hosted Linux. It verifies HTTP
delivery, connector and ingress echoes and transfers, and connector interruption and recovery on 16
retained sockets. A missed ordinary offer fails any tier, including a missed
direct control. The relay-kill workload records expected interruptions separately.
One-pass timings are informational. Each run keeps its logs, raw samples and
summary under `bench-results/`; set `RESULTS` to a fresh directory to name it.

The 37 primary measurements are:

- HTTP request p95 at 32 and 256 requests/s, each over QUIC and WSS.
- PostgreSQL request p95 through the connector.
- Automatic UDP echo request p95 for 256 B and 64 KiB on one and 16 sockets.
- Automatic UDP upload, download and full-duplex MiB/s on one and 16 sockets.
- Worst automatic UDP fallback and recovery times.
- The same echo and transfer measurements for forced UDP relays, once through
  a connector and once through ingress.

The other measurements help explain a change. For example, if scheduled time
increases while request time stays flat, check generator delay. The 10% budget
applies to the primary measurements. Correctness checks apply to every workload.

## workloads

For `bench:profile`, choose `web32`, `web128`, `web256`, `latency`, `loss`,
`postgres`, `relay`, `control`, `mixed`, `stability`, `fleet8`, `fleet32`, or
one of the `udp-` and `ingress-` profiles below.

| Workload            | Offered work                                                                                                                                                                                                                                                            |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Application traffic | Eight protected HTTP services, 32 KiB verified responses, 32/128/256 requests/s for 30 seconds per path. Reused HTTP/1.1 connections; the 128 requests/s case also measures new HTTPS connections.                                                                      |
| Network conditions  | The 128 requests/s workload with 20 ms added publisher–relay RTT or 0.1% packet loss in each direction, active before publication. Ingress can still reach the publisher over direct UDP.                                                                               |
| Database            | 256 indexed reads/s for 30 seconds against 1,000 rows. Verify each 256-byte result through eight warm TLS/SCRAM sessions, direct and through a native connector. Session PIDs and dial counts must stay unchanged. One QUIC publisher, normal connector path selection. |
| Connector paths     | Compare plain TCP with direct UDP, relay-only delivery and automatic selection. Measure UDP interruption separately on retained sockets.                                                                                                                                |
| Faults              | Offer 128 requests/s for 100 seconds, with 32 progressing streams. After five seconds, kill one relay process for 31 seconds or restart one of two controls.                                                                                                            |
| Competing traffic   | 128 interactive requests/s, 32 progressing streams, and 32 Mbit/s in each direction for 30 seconds. Busy and interactive services use different application listeners but share infrastructure.                                                                         |
| Sustained traffic   | 128 requests/s and 32 progressing streams for ten minutes. Record latency drift, the resource curve, first/last-minute mean memory, and open-file change.                                                                                                               |
| Quiet fleet         | Eight or 32 ready services for one minute. Count control's observed SQL commands with normal maintenance workers and renewal timings.                                                                                                                                   |

Each repetition creates disposable PostgreSQL and a separated Linux topology:
two controls, two ingress processes behind HAProxy, two relay services, four
publisher processes, four application listeners, and four visitors. Each tnl
process has one CPU and 512 MiB; controls have 1 GiB. Targets, visitors, and
PostgreSQL have separate limits. The database workload selects one publisher,
one target, and one built native connector.

HTTP services alternate forced QUIC and WSS publisher connections, running both
cohorts together. Each receives half the total offered HTTP rate. Internal
forwarding keeps its normal QUIC-first/WSS-fallback policy. The labels do not
mean every hop uses that transport. Direct HTTPS reaches the same application
listeners with the same payload and rate, but without tnl visitor authorization.
Do not subtract direct and tunneled percentiles as if they were paired requests.
Each visitor cycles through the same service list. At 32 requests/s the four
visitors give each service four consecutive slots. Recurring delays can affect
one cohort more than the other. A cohort difference alone cannot identify a
transport cost. The impairment profiles measure behavior with a worse relay
path, not a guarantee that every request crossed the impaired link.

### connector and ingress paths

```text
plain TCP    visitor ---------------------------------------------> target
direct UDP   visitor -> connector ==============> publisher ------> target
relay only   visitor -> connector ---> relay ---> publisher ------> target
auto         each peer chooses its outgoing path
```

The visitor and connector share loopback, as do the publisher and target.
All four have separate containers, CPU quotas, and memory limits. Every profile
includes plain TCP to the same target. The connector uses the native stream
owner with service authorization and TLS. Public TCP visitors present a client
certificate through the ingress address. A small echo confirms target admission
before the full echo preparation exchange. Both relay services stay live.
A changed owner, leg, publisher connection, service run, or delivery generation
invalidates the measurement.

| Profile                          | Network and evidence                                                                                                                      |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `udp-prefer-direct`              | Both ends must select direct UDP. Only probes may cross the relays.                                                                       |
| `udp-auto`                       | Same check under automatic selection. Both direct profiles add 20 ms RTT only between publisher and relays.                               |
| `udp-relay-only`                 | No added delay. Disable direct delivery at both ends and require relay data in both directions in every connector window.                 |
| `udp-adaptive`                   | No added delay. Prove direct connectivity, let each end choose, and record path changes and relay share separately per direction.         |
| `ingress-direct`                 | Direct UDP with 20 ms added publisher–relay RTT. Interrupt direct traffic and verify recovery on retained visitor and target connections. |
| `ingress-adaptive`               | Both paths available without added delay. Report relay share separately in each direction.                                                |
| `ingress-udp-udp`                | Protected UDP on both relay legs, with direct delivery disabled.                                                                          |
| `udp-udp-wss`, `ingress-udp-wss` | Protected UDP to the relay, WSS between relay and publisher.                                                                              |
| `udp-wss-udp`, `ingress-wss-udp` | WSS to the relay, protected UDP between relay and publisher.                                                                              |
| `udp-wss-wss`, `ingress-wss-wss` | WSS on both legs.                                                                                                                         |

Sample each endpoint before and after every measured tunnel phase. Check the
actual carrier in both directions using submitted and authenticated received
bytes, separately from attempts, local drops and probes. These counts include
retransmissions and QUIC overhead. Each direction must cover its verified
application bytes. Connector path
changes come from each peer's connectivity observations, which can miss brief
changes between samples. Count changes from the first observed path through
the last transfer; exclude startup and teardown traffic from the byte shares.

- Echo 256 B or 64 KiB plus a four-byte frame length for 30 seconds. Verify the
  sequence and every byte. The 64 offers/s are total across one or 16 warm
  sockets, not 64 per socket or a guarantee of 16 requests in flight.
- Transfer 8 MiB per connection per direction on one or 16 prepared sockets.
  Report verified MiB/s for upload, download, and both directions combined.
  Timing includes payload generation, SHA-256 checks, half-close, final reply,
  and EOF. This is application goodput, not raw UDP bandwidth.
- After each direct profile, drop direct UDP in both directions on 16 retained
  sockets. Verify fallback
  via the relays and recovery on a new direct path. Each interval starts when
  the fixture changes delivery and ends with the first verified echo, including
  coordination time. Verify all 16 exchanges at the target in each phase.
- Keep raw timings, counts and resource intervals. Chart endpoint CPU and peak
  sampled memory for the 64 KiB, 16-socket echo. For 16-socket duplex, sum CPU
  and Go allocations across endpoints and relays per verified GiB. Report
  throttled time and endpoint drops separately.

For local profiling use `mise exec -- task go:test:load:connector-udp DURATION=5s`.
Those in-process workers issue the next echo immediately after the previous
reply. Their CPU and allocation totals include the other roles. Their numbers
are separate from the fixed-offer reference measurements.

The stock PostgreSQL target uses the explicit classical-target TLS compatibility
policy, as the database integration suite does. Publisher-to-target TLS still
requires TLS 1.3 and verifies the CA and hostname. This exception does not change
publisher connections or visitor TLS policy.

The default network is a local Docker bridge, including on the reference VM.
Images are digest-pinned; certificates use a local CA. Builds, startup, credential
creation, and connection preparation are outside measured windows. Both paths
warm for ten seconds. Alternate profile order and reused direct/tunnel order
between repetitions. Three repetitions retain all observations; charts use their
median, except failures (sum), fault/resource-growth tails (maximum), and verified
load (minimum).

## what the numbers mean

Request-start-to-completion time measures each request after it starts. Report
wait before request start separately, including late timers and worker queueing.
Scheduled-to-completion time retains both and remains the load ladder's deadline
measurement. Compute each
duration from its own sample before taking percentiles; never subtract percentiles.
Lower generator delay is not faster request handling.

Failed, queue-expired, and missed offers count as failures, never as successful latency
samples. Missing artifacts or inconsistent counts invalidate the measurement.
No successful samples means latency is unavailable, not zero.

Fault timing starts at the observed process-exit boundary for each service's
next successful request started after that exit. The largest service response gap includes the normal
request interval. Neither is automatically an outage duration. Restored
redundancy ends only when current publisher connections and ingress routing have
recovered without replacing the service run. Retain interrupted streams and every
failed request; do not hide them in a median.

Only `bench:full` tests the entire 32/128/256 ladder. `load.rate` reports the
highest tested offered rate in each repetition with no failures and
p99 at or below 250 ms on both publisher transports and the direct control.
Keep the lowest of the three results. Its ceiling is 256 requests/s, not
maximum capacity. CPU is the busiest process
per role over the observation interval. Memory is the largest sampled cgroup
usage per role, not Go heap, per-binary RSS, or total fleet cost.
The native role owners run in test-driver processes; their resource/metrics
endpoints and driver overhead remain in each container's measurements.

These are bounded local checks, not Internet transport rankings, an overnight
soak, or production-readiness certification. Larger capacity/fault sweeps remain
explicit `go:test:load:*` runs. Production qualification also needs independent
machines, deployment-specific network conditions, longer soaks, and failure
boundaries beyond this reference topology. Preview restart is not measured.

## regression history

`bench` runs nightly at 09:17 UTC on `main`. The manual Benchmarks workflow on
`main` offers `nightly` (default) and `full`. Use the dedicated
[Linux runner](../../contributing.md#reference-benchmarks) with the
`tnl-benchmark` label. CI installs tools through the existing pinned mise
action. Nightly benchmarks and the daily 08:00 UTC fuzz campaign run by default
once merged to `main`.

Both workflows hold the `tnl-performance-machine` concurrency group for their
whole run, including manual campaigns. They cannot overlap or cancel live work.
The schedules request fuzz first, but GitHub can delay or reorder queued runs.
This lock covers Actions workflows, not commands run in a terminal: keep local
builds and experiments off the reference machine during either campaign.

Before setting `BENCHMARK_V5_GATE_ENABLED=true`, run `bench` at least three
times on one unchanged commit with no competing builds. Record the runtime
of each campaign. Compare the best and worst campaign summaries for each
primary measurement against the 10% budget. Investigate unstable measurements
rather than widening it. Confirm the pre-fix `udp-auto` workload still fails
on healthy relay traffic. Only the nightly comparison can fail CI for speed.

Every attempt retains profile logs, partial repetitions, and any complete results
for 30 days. Scheduled setup, workload, timeout, comparison, or publishing failures
open an issue assigned to `0xcadams`, or comment on the existing open issue.
Disabled runs are quiet, and a later green run does not close an issue. Reporting
and history publication run on GitHub-hosted workers; the VM has no issue-writing
or history-publishing credentials.

Compare with the last passing different commit in the same suite and tier.
Match the repetition count, runner, hardware, OS, Go, Docker resources, Docker
kernel, and exact fixture image. Suite 2–4 history stays readable. A new
suite, tier or environment needs its own baseline. Keep failed measurements
even in report-only mode; they cannot become the next passing baseline.

The `bench` branch retains up to 200 main measurements per history:
`results.json` for nightly runs and `full.json` for full runs.
Publishing validates the main commit and retries conflicting writes without
overwriting other runs. The website reads `results.json` at request time with a
five-minute cache; publishing does not redeploy it.

The `bench` GitHub ruleset requires signed commits and blocks deletion and force
pushes. A separate writer ruleset permits only the benchmark publisher app to
update the branch; its exception does not bypass those protections. The app key
lives in the main-only `benchmark-publishing` environment, used only by the hosted
publishing job. The job requests a repository-scoped token and updates history
through GitHub's Contents API, without pull requests or CI checks on the data branch.

Keep metric IDs stable after merge. Change the suite version when a workload or
measurement meaning changes. Keep local result files ignored; put reviewed local
numbers in the PR description, never in published reference history.
