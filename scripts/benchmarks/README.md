# reference benchmarks

```sh
mise exec -- task bench
mise exec -- task bench:test
```

Suite 2 asks what visitors see under load and through failures. It reuses
`go:test:load:runtime`, including its publishers, fixed-offer visitors, resource
observers, fault owner, and joined shutdown. It replaces the unmerged in-process
reference suite; its measurements are not comparable with suite 1.

## workloads

| Workload            | Offered work                                                                                                                                                                                                                                                     |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Application traffic | Eight protected HTTP services, 32 KiB verified responses, 32/128/256 requests/s for 30 seconds per path. Reused HTTP/1.1 connections; the 128 requests/s case also measures new HTTPS connections.                                                               |
| Network conditions  | The 128 requests/s workload with 20 ms added publisher RTT or 0.1% packet loss in each direction, active before publication. Direct traffic does not cross that impaired path.                                                                                   |
| Database            | 256 indexed reads/s for 30 seconds against 1,000 rows. Verify each 256-byte result through eight warm TLS/SCRAM sessions, direct and through a native connector. Session PIDs and dial counts must stay unchanged. One QUIC publisher, no connector direct path. |
| Faults              | Offer 128 requests/s for 100 seconds, with 32 progressing streams. After five seconds, kill one relay process for 31 seconds or restart one of two controls.                                                                                                     |
| Competing traffic   | 128 interactive requests/s, 32 progressing streams, and 32 Mbit/s in each direction for 30 seconds. Busy and interactive services use different application listeners but share infrastructure.                                                                  |
| Sustained traffic   | 128 requests/s and 32 progressing streams for ten minutes. Record latency drift, the resource curve, first/last-minute mean memory, and open-file change.                                                                                                        |
| Quiet fleet         | Eight or 32 ready services for one minute. Count control's observed SQL commands with normal maintenance workers and renewal timings.                                                                                                                            |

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

The stock PostgreSQL target uses the explicit classical-target TLS compatibility
policy, as the database integration suite does. Publisher-to-target TLS still
requires TLS 1.3 and verifies the CA and hostname. This exception does not change
publisher connections or visitor TLS policy.

The default network is a local Docker bridge, including on the reference Mac.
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
measurement. Keep its metric IDs and regression checks unchanged. Compute each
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

The load ladder reports the highest tested offered rate with no failures and
p99 at or below 250 ms on both publisher transports and the direct control.
Its ceiling is 256 requests/s, not maximum capacity. CPU is the busiest process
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

The full suite runs nightly at 09:17 UTC, or manually, on `main` only. PRs and
main pushes do not start reference measurements. Register one macOS runner with
the `tnl-benchmark` label. CI installs tools through the existing pinned mise
action. Nightly benchmarks and the daily 08:00 UTC fuzz campaign run by default
once merged to `main`.

Both workflows hold the `tnl-performance-machine` concurrency group for their
whole run, including manual campaigns. They cannot overlap or cancel live work.
The schedules request fuzz first, but GitHub can delay or reorder queued runs.
This lock covers Actions workflows, not commands run in a terminal: keep local
builds and experiments off the reference machine during either campaign.

Measurements and comparisons start report-only.
Before setting `BENCHMARK_GATE_ENABLED=true`, run at
least three complete unchanged-commit suites with no competing builds. Review
every gated measurement's between-run spread against the unchanged 10% budget;
investigate unstable measurements rather than widening it.

Every attempt retains profile logs, partial repetitions, and any complete results
for 30 days. Scheduled setup, workload, timeout, comparison, or publishing failures
open an issue assigned to `0xcadams`, or comment on the existing open issue.
Disabled runs are quiet, and a later green run does not close an issue. Reporting
and history publication run on hosted Linux workers; the Mac has no issue-writing
or history-publishing credentials.

Comparisons require the same suite, repetition count, runner, hardware, OS, Go,
Docker resources, Docker kernel, and exact fixture image. Diagnostic resource,
fleet, and throughput figures are not gated. Failures regress from zero. A failed
main comparison is retained but does not become the next passing baseline.
Environment changes need a new main reference.

The history keeps the latest 200 main runs on `bench`.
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
