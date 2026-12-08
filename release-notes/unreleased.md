# unreleased

## runtime metrics use OpenTelemetry

Native `tnl` and `tnld` now use OTel's Go runtime instrumentation instead of the
Prometheus Go collector. Metrics no longer contain legacy summaries or change
their names and types based on the receiver. Prometheus remains available through
`/metrics`, as an output of the same OTel instrumentation.

This is an explicitly owner-approved breaking change to runtime metric names and
types, to remove the legacy collector and backend-specific conversion rather than
keep compatibility aliases. Update dashboards and alerts before upgrading:

| Previous metric              | Replacement                                                                                                                                                                                          |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `go_goroutines`              | OTLP `go.goroutine.count`; scrape `go_goroutine_count`.                                                                                                                                              |
| `go_memstats_*`              | OTLP `go.memory.used`; scrape `go_memory_used`, broken down by `go.memory.detailed_type` (`go_memory_detailed_type` in scrapes). These memory classes are not one-to-one renames of the old metrics. |
| `go_gc_duration_seconds`     | Opt-in OTLP histogram `go.memory.gc.pause.duration`; scrape histogram `go_memory_gc_pause_duration`. No precomputed quantiles.                                                                       |
| GC summary observation count | Opt-in OTLP counter `go.memory.gc.cycles`; scrape `go_memory_gc_cycles`, for completed GC cycles. The pause histogram counts individual stop-the-world pauses, not GC cycles.                        |

Enable the experimental upstream GC metrics with:

```sh
OTEL_GO_X_RUNTIME_METRICS_OPTIN=go.memory.gc.cycles,go.memory.gc.pause.duration
```

Histogram buckets come from Go's runtime. Their sums are estimates from bucket
lower bounds, not the old summary's exact total. Derive percentiles from buckets;
do not reuse queries that treated the old process-local quantiles as observations.
Other old `go_*` families are removed, not aliased.

Process CPU time, RSS, virtual memory, open/maximum file-descriptor counts, and
process start time keep their existing `process_*` names. They are now recorded
directly through OTel; unsupported OS measurements are omitted rather than zeroed.
`OTEL_SDK_DISABLED=true` now disables all metrics, including runtime/process
scrapes, instead of leaving passive Prometheus collectors active.

All OTLP receivers use bounded metric requests, with further splitting after HTTP 413. Retries of a later chunk do not replay completed chunks. This change does
not migrate databases or deploy production.

Demo RTT refresh and repeated-ping fixes are recorded in
[0.2.0-rc.8](v0.2.0-rc.8.md).

Ingress measurement, RTT displays, and the approved discovery and configuration
rename are recorded in [0.2.0-rc.7](v0.2.0-rc.7.md).
Regional cutover fixes are recorded in [0.2.0-rc.2](v0.2.0-rc.2.md).
