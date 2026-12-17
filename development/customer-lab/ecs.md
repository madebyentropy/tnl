# Fargate startup and capacity

Use the [customer lab commands](../../contributing.md) in a dedicated AWS
account. Run `customer-lab:postgres` to time a visitor starting a publisher
from zero. Run `customer-lab:ecs` to separate ECS startup from the time spent
signaling demand. Use the same region, Availability Zone and regional image
repository when comparing builds.

## What the timers include

The visitor test starts an authenticated PostgreSQL connection and a verified
HTTPS request together, before a task exists. It uses the stack's activation
function and scaling policies. Later it closes all sockets, keeps the local
listener, waits for ECS to reach zero, deploys at zero and connects again.

The direct test removes the scaling policies. For each `ecs_start`, time zero
is just before the fixture calls `UpdateService` to go from zero to one.
The fixture waits for that task to stop before the next sample. It requests
a new deployment at zero before the final sample.

| Offset from request                            | Source                                                                  |
| ---------------------------------------------- | ----------------------------------------------------------------------- |
| `ack`                                          | Return from `UpdateService`                                             |
| `created`, `pull_start`, `pull_end`, `running` | ECS task timestamps                                                     |
| `registered`, `db_ready`, `all_ready`          | Control's publisher and service run records                             |
| `routed`                                       | First observation of both HTTP runs at ingress                          |
| `query`, `https`                               | First successful responses, with new connections started after `routed` |

The database query checks the current backend in `pg_stat_ssl` for TLS 1.3.
HTTPS checks the server certificate, status and echoed path. The first task
obtains a wildcard certificate. All starts in one run must share that order.
Subtract offsets within a sample before summarizing a phase. The timestamps
come from different clocks and the observations include polling time.

## December 2026 baseline

Direct starts in `us-west-2`, `usw2-az3`, Linux ARM64, regional ECR,
stripped binaries and a distroless image:

| vCPU |  MiB | Starts | Median first query |           Range |
| ---: | ---: | -----: | -----------------: | --------------: |
| 0.25 |  512 |      6 |           23.587 s | 21.006–37.687 s |
|  0.5 | 1024 |      4 |           20.901 s | 18.950–24.284 s |
|    1 | 2048 |      4 |           24.204 s | 20.078–28.047 s |

Across 14 starts, median time to the first query was 22.645 s. Median HTTPS
time was 22.197 s (18.646–37.370 s). These exclude the activation signal.
Median request to task creation was 5.375 s, creation to image pull 11.954 s,
image pull 1.624 s and running to first query 2.152 s. Most of the wait
preceded image pull. Extra CPU did not consistently shorten startup.

### Visitor-triggered start and idle scale-in

In `us-west-2` run `f958acd18047` (0.25 vCPU, 512 MiB), the first
authenticated PostgreSQL query took 72.558 s and HTTPS took 73.378 s.
Two `Wake` samples produced one increase from zero to one. The first sample
preceded the scaling action by 42.702 s. This is one observation, not a
latency bound.

The last nonzero `PeakVisitors` sample was in the 20:58 UTC minute. The next
18 minutes reported zero visitors, with the task still using about 9–10% CPU
and 6% memory. Application Auto Scaling set desired capacity to zero at
21:16:55 UTC, about 19½ minutes after the last test connections closed.
ECS reported zero running tasks during `STOPPING`. The fixture checked for
withdrawal too early, so this run did not measure the second start.

## Capacity

The last task in a direct run uses a lab-only health probe to sample process
CPU ticks, resident memory and open file descriptors. CPU is normalized to
the task allocation. Check idle PostgreSQL sessions, single and concurrent
queries, 1 MiB responses, repeated TLS connections and retained HTTPS upgrades
with echo traffic. The fixture stops adding sockets at 75% resident memory.
That guard is for the experiment, not a scaling threshold.

At 1,000 retained upgrades, the three sizes used 311, 301 and 306 MiB RSS
respectively. The smallest task crossed the guard at 1,464 visitors (422 MiB).
With 24 database clients, the half- and one-vCPU runs measured 4,134 and
8,640 queries/s. The smallest run preceded the database sweep and revised
CPU sampling. These runs also predate the single-session idle and TLS churn
cases. Repeat all sizes after changes to stream memory or the publisher
image before using these numbers to size a service.
