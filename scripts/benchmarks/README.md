# reference benchmarks

```sh
mise exec -- task bench
mise exec -- task bench:test
```

Each run records five repetitions and their medians, except failed probes,
which are totaled across all repetitions. The native runtime uses
the same control, ingress, relay, publisher, and connector owners as the
integration tests. PostgreSQL is disposable and digest-pinned. Certificates come
from a local CA. No public service or production server is measured.

| Measurement                  | Work                                                                                                                                                                                                                                |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Publish readiness            | Enroll a publisher, start a service run, obtain a certificate, connect both slots, and complete a verified HTTPS request.                                                                                                           |
| HTTP latency                 | 64 verified 1 KiB responses per repetition, with new visitor connections or one reused connection; p50 and p95.                                                                                                                     |
| PostgreSQL connector latency | 64 `SELECT 1` calls through a relay-only connector, including connection and authentication for new connections, or using one warm connection; p50 and p95.                                                                         |
| Transfers                    | One unpaced 16 MiB upload and download per repetition on a warm HTTPS connection; every byte is checked.                                                                                                                            |
| Resources                    | Live Go heap after GC and process CPU over one second, idle or with 32 held streams and 32 requests/second. All native owners and the visitor share the measured process; PostgreSQL and the CA do not. This is not per-binary RSS. |
| Control                      | Prepare/start and renew 1 or 32 services concurrently, or authorize one watch batch. Record wall time divided by service count and actual database round trips per service, excluding a warmup.                                     |
| Relay recovery               | Abruptly interrupt one connected relay with a spare already ready. Probe HTTPS until two current publisher connections are restored; record elapsed time and failed probes.                                                         |

QUIC and WSS run separately. Direct connector paths are disabled. Compilation,
database setup, and daemon startup are outside the measurement windows. Default
lease and publisher renewal timings stay in force. Results are local reference
measurements, not Internet latency or a capacity promise.

The gate compares against the latest passing main result with the same suite
version, sample count, runner, hardware, OS, Go, and Docker settings. A result more
than 10% worse fails. CPU changes also need to exceed one percentage point so
near-zero idle usage does not fail on tiny absolute changes. Any failed recovery
probe regresses from a zero-failure baseline. A failed main result is saved but
does not become the next baseline.

The history keeps the latest 2,000 main runs on `bench`.
Publishing validates the main commit and retries conflicting writes without
overwriting other runs. The website reads `results.json` at request time with a
five-minute cache; publishing does not redeploy it.

The `bench` GitHub ruleset requires signed commits and blocks deletion and force
pushes. A separate writer ruleset permits only the benchmark publisher app to
update the branch; its exception does not bypass those protections. The app key
lives in the main-only `benchmark-publishing` environment, used only by the hosted
publishing job. The job requests a repository-scoped token and updates history
through GitHub's Contents API, without pull requests or CI checks on the data branch.

Keep metric IDs stable. Change the suite version when a workload or its
measurement meaning changes. Qualify changes on the reference Mac before
replacing its baseline.
