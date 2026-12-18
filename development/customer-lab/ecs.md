# Fargate startup and capacity

Use the [customer lab commands](../../contributing.md) in a dedicated AWS
account. Use the same region, Availability Zone and regional image repository
when comparing builds.

## What the timers include

ECS starts one setup task. For cold-start tests, the driver stops it before
approval and changes the task definition through CloudFormation at zero.
The fixture checks that the service stays at zero through approval and push.

`customer-lab:activation` times concurrent PostgreSQL and HTTPS visitors from
zero. For each `visitor_start`, time zero is just before starting the connector
and sending the HTTPS request. The timer includes control authorization, the
customer Lambda, ECS startup and both connections. `visitor_summary` reports
the minimum, median and maximum for each protocol.
Compare `request` with the corresponding `launcher_start` timestamps. A
second invocation can check capacity while the first task is starting.
`remaining_leases` counts service runs that had not closed, withdrawn or
expired when ECS reported the task stopped.

`customer-lab:ecs` removes the scaling policies and sets the initial count
to zero instead. Each `ecs_start` begins just
before the fixture calls `UpdateService` to go from zero to one. Visitors
connect only after ingress can route both HTTP services.

Both tests close the sockets, request zero tasks and wait for the old task to
stop between samples. The last sample follows a deployment at zero. Only
`customer-lab:postgres` waits for automatic idle scale-in. It holds a
transaction across discovery permission changes and both changes of
`MinTasks` (0 → 1 → 0), checks duplicate activation during scale-out and
reuses the original listener after the last task stops.

`customer-lab:warm` starts at a minimum of one. Before approval, the fixture
waits for one running task, requests two and changes the task definition
through CloudFormation. It checks that both tasks are still wanted, approves
the installation and exercises PostgreSQL and HTTPS without activation.

| Offset from request                            | Source                                                            |
| ---------------------------------------------- | ----------------------------------------------------------------- |
| `ack`                                          | Return from the fixture's `UpdateService` call (`ecs_start` only) |
| `created`, `pull_start`, `pull_end`, `running` | ECS task timestamps                                               |
| `registered`, `db_ready`, `all_ready`          | Control's publisher and service run records                       |
| `routed`                                       | First observation of both HTTP runs at ingress (`ecs_start` only) |
| `query`, `https`                               | First authenticated query and first verified HTTPS response       |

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

### CloudWatch startup experiment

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

Two more cold starts with the alarm took 89.087 s (`289b828f7298`) and
85.874 s (`063503298f8d`) to the first authenticated query. The first
`Wake` sample preceded the scaling action by 55.668 s and 57.331 s
respectively. The launcher now calls ECS directly. The `PeakVisitors`,
CPU and memory metrics still drive ongoing scaling.

In `289b828f7298`, ECS reported zero running tasks after 18 min 44 s.
The connector observed withdrawal and the task reached `STOPPED` after
19 min 23 s. A deployment at zero left the service idle. A new socket on
the original listener reached PostgreSQL in 39.382 s.

In `063503298f8d`, the deployer added and removed RDS instance, RDS cluster
and EKS cluster permissions with a transaction open. The role ID, task
definition, deployment, desired count, service run and backend PID stayed
the same. The last task stopped after 18 min 56 s of inactivity. A new
socket on the original listener reached PostgreSQL in 51.407 s.

### Direct Lambda startup

In `us-west-2` run `f44948814ddb`, concurrent visitors reached authenticated
PostgreSQL in 32.289 s and verified HTTPS in 33.391 s from zero. The launcher
ran once for 1.077 s, without reserved concurrency. ECS started one task
(0.25 vCPU, 512 MiB). The scalable target stayed at a minimum of zero and
a maximum of two. Application Auto Scaling recorded no startup action.

ECS created the task at 22:13:01.110 UTC. Image pull took 6.544 s, starting
10.996 s after task creation. The task started at 22:13:19.285 UTC.

After the last visitor disconnected, ECS reported zero running tasks at
18 min 55 s. The connector saw the withdrawal before the task reached
`STOPPED` at 19 min 34 s. Deploying at zero kept the service idle. The next
socket on the original listener reached authenticated PostgreSQL in 21.620 s
using the existing certificate.

The six visitor starts in `4d5a3cba6886` used the same task size. The
fixture requested zero between samples. The first start issued the
certificate and took 28.570 s for PostgreSQL and 27.774 s for HTTPS.
The next five reused it, including a deployment at zero before the last start.

| Visitor    |  Minimum |   Median |  Maximum |
| ---------- | -------: | -------: | -------: |
| PostgreSQL | 18.793 s | 27.712 s | 80.342 s |
| HTTPS      | 18.038 s | 27.053 s | 79.928 s |

Sample three began at 22:30:39.432 UTC. The launcher first ran at
22:31:26.940 UTC, 47.508 s later. ECS created the task at 56.846 s.
The previous task had stopped without a clean shutdown. In a separate
PostgreSQL regression, losing both relay connections put the old run back
in `starting`, blocking activation until its lease expired. Control now
lets the launcher check capacity as soon as that run loses both connections.

In the next six starts (`565015782c97`), the first launcher invocation
followed each request by 535, 59, 66, 76, 106 and 67 ms respectively.
Each start used one invocation. The first task issued the certificate;
the next five reused it. All six stops left zero outstanding service
leases, so this run did not reproduce the stale-lease case.

| Visitor    |  Minimum |   Median |  Maximum |
| ---------- | -------: | -------: | -------: |
| PostgreSQL | 18.609 s | 24.307 s | 26.940 s |
| HTTPS      | 17.885 s | 23.385 s | 26.542 s |

### Changing the minimum

Run `75b4f8698b7e` started from zero in 28.568 s for PostgreSQL and 27.758 s
for HTTPS. With a transaction open on backend 673, the deployer added and
removed discovery permissions, then changed `MinTasks` from zero to one and
back to zero. The launcher kept its identity. It lost its ECS permissions
while warm and regained them on demand. The approved installation, publisher
role, task definition, ECS deployment, service run and backend stayed the same.
After the last socket closed, ECS reported zero running tasks at 18 min 3 s.
The task stopped at 18 min 43 s. The next authenticated query through the
original listener took 29.214 s.

In warm run `012f7e5db89c`, the service reached one task and the fixture
raised it to two. CloudFormation sent `desiredCount: 0` with the new task
definition, even though the template value was unchanged. Both tasks
stopped. The stack now omits `DesiredCount`.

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
