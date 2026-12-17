# checking keepalive

See the [demo readme](../readme.md) for an introduction.

From the repository root:

```sh
mise exec -- task js:keepalive:test
mise exec -- task js:keepalive:test:browser
```

The routine tests build the page and budget the whole initial script graph
(115 KB minified / 35 KB gzip), plus all optional scripts (160 KB / 58 KB).
The browser check runs that build under the site's CSP in Chrome with fixture
peers and a fixture publisher worker. It checks background check-ins, host
reports, asset verification, volunteering, stopping and failed lazy loads.

### publisher admission

The audience target remains one publisher per 50 active tab leases, with a
minimum of three. Admission is a separate decision in `Gossip.maybeStart`:

- a publisher serves for one minute before inviting another;
- growth demand must remain unmet for 30 seconds; minimum redundancy and a
  donor's own replacement do not wait for that growth check;
- each one-minute window rotates eligible donors and spreads their start times;
- a donor needs to have served for a minute and have enough time left for
  startup at its assigned slot; unusable donors do not occupy a slot;
- each donor can spend its opportunity once, including an abandoned or failed
  start; cancellation releases the invitation, not the time budget;
- known starts consume a separate concurrency allowance.

For a coherent view containing `H` publishers:

```text
growth allowance  = max(4, ceil(H / 10))
starts/minute     = min(H, growth allowance + ceil(H / 15))
concurrent starts = max(2, ceil(H / 5) + ceil(H / 10))
```

The replacement shares come from normal 15-minute turns and the three-minute
startup deadline. They leave room for steady turnover rather than treating
replacements as unlimited growth.

This is backpressure over each publisher's gossip view, not a strict global
quota. Incomplete or partitioned rosters can choose different donors. Tests cover
the coherent-view budget, sustained demand, startup overlap, failed-attempt
accounting, replacement priority, clock rollback, and turnover.

Publishers report their own `joinedAt` time in gossip. It is separate from the
fleet's earlier `startedAt`; neither a normal turn nor a bootstrap expiry can
establish when a remote publisher joined. The optional field preserves older
reports, whose age remains unknown and competes as before.

Slot eligibility and replacement priority use fixed times within the minute.
Otherwise a donor aging out of its slot, becoming old enough, or crossing the
replacement warning could hand an already spent position to another donor.
A late poll still checks the donor's actual remaining startup time. Missed
positions are not reassigned in that window. These checks do not change the
growth or concurrency budgets, startup deadlines, or publisher identities.
Gossip still caps messages at 24 KiB and 40 changes, reserving room for the
helper target and audience envelope. Reports with every optional field may send
fewer changes; the remaining reports keep their send opportunities.

`task go:test:integration:keepalive` starts actual Go/WASM publishers in Chrome
against disposable control, ingress, relays, and PostgreSQL. It holds a peer copy
and an exact-run readiness reply, copies the donor's certificate, and stops the
donor with a visitor response still open. Independent visitors check both hosts.
It also pauses JavaScript/WASM execution in one of two separate Chrome publisher
contexts before headers and during a partial response. The fixture's shared
address selects that publisher but remains distinct from both exact aliases.
With no response identity, recovery must reach both exact publishers within a
3,605 ms remaining reader budget. With headers identifying a partial response,
it must avoid retrying the same publisher's alias. The real proxy serves a
complete verified file from the awake publisher, then serves again after resume.
Attempt evidence is emitted even when a sample fails.
The fleet suffix, shared-address selection, and browser-to-fixture network hop
are adapted; visitor TLS and the publication owners are real. This does not test the hosted enrollment
endpoint or a complete unattended 15-minute browser turn.
The fixture uses registered deployment credentials with narrow certificate names,
not Keepalive's enrolled wildcard scope. Each real publisher therefore obtains
its own certificate; this check does not qualify cross-publisher installation of
the copied certificate. Certificate selection and authorization have separate
unit and state integration coverage.

The debugger pause is a suspension regression, not iPhone or Android
device qualification. On real devices, keep another host awake, then switch
apps and lock the hosting phone. Check fresh visitor loads while it is asleep
and after reopening it. No browser event or final departure report is required
for another active host to serve.

`task js:keepalive:handoff` uses Chrome and an explicitly approved empty fleet to check
browser handoffs, certificate reuse, final-host outage, and restart.

`task js:keepalive:restart` closes Chrome and reopens its saved profile on
the production fleet. It checks that the seed and its next volunteer reuse the
certificate. See [operations](../operations.md#load-tests).

The restart harness blocks managed issuance before both page and dedicated-worker
requests leave Chrome, including the first seed. It reserves decoded request and
response bodies against one 128 MiB budget and stops after ten minutes.
Its bounded HTTP fetch hop uses HTTP/1; do not report it as native Chrome HTTP/2
qualification. WSS publisher connections still run in Chrome.
Run `mise exec -- task js:keepalive:smoke-guards` to check these guards entirely on
loopback before a live run.

The caller still owns infrastructure observation, credential revocation, and
endpoint-verified teardown. The harness retains the fresh volunteer profile until
that owner verifies revocation; it never removes the production seed profile.

### bounded failure evidence

The existing browser diagnostic event carries audit report attempts and
admission summaries. Audit summaries retain the first failure independently
of later shutdown cancellation. Admission summaries contain gate counts, the
last decision's target, publisher/start counts, selected rank and window budget.
Their sequence and cumulative poll count expose gaps between received summaries;
they do not reconstruct an omitted roster or prove that an offered slot was ready.

The passive Node Fetch observer reports `clientHelloIDSource: "unavailable"`
when it did not receive a keylog event. It cannot correlate a pre-handshake
stall by inventing a random, replacing Fetch, or changing TLS.

For a separately approved campaign, `task js:keepalive:worker-tail` accepts
`MANIFEST`, `SCRIPT`, and `SECONDS` (at most 1800). It reads existing Worker
logs and emits allowlisted starts/finals and one bounded warning summary on
stdout, for the existing campaign evidence. It stores no raw invocation
headers, bodies, addresses, or CLI warning text, stops on denied access, and
does not retry credentials. It sends no application requests. Do not save raw
Wrangler output alongside it.

Reconcile that saved, sanitized evidence offline:

```sh
mise exec -- task js:keepalive:worker-evidence \
  MANIFEST=release.json CAMPAIGN=campaign.ndjson \
  TAIL=worker.ndjson REPORT=worker-completeness.json
```

The report never overwrites an existing file. It separates parser health,
missing finals, missing attempt starts, unmatched finals, HTTP error finals,
warning categories, and exhausted evidence capacity. A missing record is not
a request failure or proof of sampling. `measuredComplete` requires every
measured request's final and every attempt start named by those finals; a
zero-attempt HTTP 503 remains an observed HTTP outcome. An empty measurement
set cannot pass.
Completeness is not workload success: a complete report can contain HTTP
failures. If `sourceSummaryReceived` is false, warning evidence is unknown.

### publisher runs

`js:keepalive:publishers` replaces the temporary publisher controllers. Copy
`publisher.example.json` outside the checkout and fill in the existing deployment,
seed profile and certificate fingerprint. Pass the pinned release manifest
separately. Set `controlTokenFile` to a private file on the controller containing
one current control access token for the selected server with management access
to the deployment. Keep it refreshed through cleanup. The controller reads the
file before each inventory or revocation request. It sends no token to workers.

Set `browserBuild.releaseID` to that approved manifest's ID and
`browserBuild.publisherRevision` to the clean source commit embedded in its
publisher WASM. Before starting a browser, the controller checks the deployed
manifest, worker/WASM bytes, and the WASM's actual Go build identity. A matching
serving image or CLI version is not proof of a matching browser build.
The outer worker owner should run the same check before starting EC2:

```sh
mise exec -- node demos/keepalive/scripts/check-browser-build.ts \
  --manifest /private/release.json --release "$BROWSER_RELEASE" \
  --publisher-revision "$PUBLISHER_COMMIT"
```

Inside `scripts/browser-workers.ts run --fleet ... -- <command>` from `tnl.dev`:

```sh
mise exec -- task js:keepalive:publishers \
  CONFIG=/private/publishers.json MANIFEST=/private/release.json \
  REPORT=/private/new-publishers.ndjson APPROVE_PRODUCTION_CAMPAIGN=1
```

The worker owner supplies `KEEPALIVE_LOAD_WORKERS` and stops its exact EC2
instances when the command exits. The runner creates a fixed set of browser
contexts on `us-west-1` runners only. East and mixed-region inventories are
rejected before startup. This does not move control, ingress, or relays.
Each worker needs an explicit declared browser limit, and the allocation
must fit before any publisher starts. Each context retains its identity
across failed and completed turns. Starts alternate workers, with
`startIntervalSeconds` between each navigation attempt, including retries
(default: three seconds). A volunteer can keep waiting for an invitation.
There is no cumulative attempt, enrollment, arrival, or HTTP-byte ceiling.

Browser requests travel directly from Chrome in its own region. Each runner also
executes its reader, presence, and exact-run verification work locally. The
controller receives measurements and host lists, not copied application bodies.
Readers have their own connection pool. Slow requests and failed probes remain
observations; failed reachability checks do not destroy a running publisher.

The configuration supplies one run duration. A successful run reaches the target
in complete independent verification rounds and holds it for `holdMinutes`.
Missing or failed rounds restart that hold. `startupVerified` counts current
turns that have passed at least one check; `independentlyVerified` counts only the
current round. Each check verifies the exact run, asset, and certificate fingerprint.

Set `audience` to the campaign-wide number of virtual tab leases: for example,
`"publishers": 200, "audience": 10000` keeps 10,000 leases even if runner limits
change. The controller splits this total across workers without rounding it up.
Raising a worker's declared limit does not start additional publisher contexts.
The start record retains the audience, per-worker allocation, and declared limits.
Omitting `audience` preserves the old allowance of 50 leases per publisher slot.

The synthetic audience ramps on a fixed timetable, independent of the live
publisher count. `audienceRampSeconds` defaults to 600. Each worker visits
each of its virtual tabs once every two minutes.
Tabs enabled during a pass begin on their next scheduled visit; there are no
immediate retries or catch-up bursts. These are protocol leases, not browser tabs.
Each UUID stays on one run until closure is confirmed or its old lease expires,
including the possible refresh from a lost reply. Assignment leaves room for
real visitors inside the app's per-host presence limit.

Audience observations distinguish the requested target from acknowledged leases
on current runs. An absent run is not counted live. Failed, missed, and pending
heartbeats remain visible; insufficient offered demand is not server capacity.
Readers retain the six-second HTML-plus-script budget, a per-transfer request ID
for the edge's bounded attempt logs, and response `Server-Timing` observations.
Shutdown cancellations are counted separately from reader failures.

Reports retain observed ingress and relay regions and both transports for reader,
presence, verification, and browser-copy responses. Native responses use tnl's
path headers; proxied page loads use the edge's bounded `Server-Timing` diagram.
`routing` snapshots distinguish west-only paths, observed non-west hops, and
unknown metadata, with counts by workload and path. These are application HTTP
observations, not every packet or control API call. The bootstrap seed and
operator health probes remain local and are not west-runner traffic. Missing
headers, failed requests without a response, and unrecognized regions stay
unknown; runner location never fills them in.

Shutdown closes browser contexts, joins workers, closes owned runs, and revokes
only identities created by this invocation. It verifies the original identities,
seed directory, and empty public fleet. A private `REPORT.cleanup.json` retains
outstanding run credentials and identity IDs for recovery. Cleanup has a
80-second grace period inside the worker owner's 90-second cancellation grace;
an incomplete cleanup exits unsuccessfully and retains that journal.

Managed certificate issuance and requests outside the selected fleet/control
origins are blocked. The restart smoke keeps its separate small-workload budget;
the publisher runner does not use that network wrapper.

### failure evidence and the continuous-host target

Exact-run probes report `ok`, `reason`, `stage`, HTTP `status` when received,
`expectedRunID`, `expectedRunNumber`, a validated `observedRunID`, and bounded
cause names/codes. Response, run-header, body, and hash failures stay separate.
`abortSource` distinguishes the caller's signal from the probe's six-second
deadline; a caller's `TimeoutError` remains a deadline, not a requested stop. A failed probe is
not retried inside that observation, including a reused-socket reset.

Direct presence and verification fetches also retain a `request_trace` with
the exact run and request IDs, connection-setup/request/header timing, observed
socket reuse and TLS resumption, caller-abort timing, and safe failure codes.
`connection_trace` separates DNS completion, TCP address attempts, TCP connection,
TLS readiness, remote end, errors and close. Times are elapsed from socket setup,
not durations of individual phases. Events are bounded; suppressed events are
counted. `observer_closed` is the end of observation, not a claim that the socket
closed. The observer never closes the measured socket.

A connection ID groups requests that actually used the same observed socket.
`connectAttemptID` instead names setup initiated in that request's context;
another queued request may eventually use it. Do not treat the initiating request
as proof of actual socket use. The start record retains Node, OpenSSL and bundled
Undici versions.

For TLS connections, an in-memory `keylog` listener reads only the public client
random and immediately hashes it into ingress's existing `client_hello_id`
format. It does not read or retain the traffic-secret field, write a keylog file,
add an ALPN tag, or change TLS settings. A handshake that has not produced a
keylog event has no observed correlation ID. Missing diagnostics remain unknown,
not successful or west-routed. Client HTTP send is not proof that the publisher
received the request. Remote-end, error, close and abort ordering are evidence,
not proof of which component caused a network reset.

The observer does not replace fetch, retry requests, or change deadlines.

For the failure hypotheses, deterministic TLS/cold-proxy reproductions, and the
opt-in passive TCP witness that can correlate a ClientHello before a keylog event,
see [failure investigation](failure-investigation.md).

Browser terminal messages keep their existing fields. Optional diagnostics name
the startup or serving stage, reason, status, and safe causes; independent cleanup
failures are retained separately. `keepalive diagnostic` records that terminal
message without changing the existing `keepalive ended` string. The publisher
runner includes these facts and the available milestone times in `turn_failed`
and `turn_ended`. Normal ends distinguish expiry, confirmed replacement, surplus
retirement, and a requested stop. The old `expired` field still includes voluntary
retirement for compatibility. Publication is a milestone, not proof that peer
confirmation or an independent visitor has succeeded.

The worker cannot voluntarily retire before its replacement window, about eleven
minutes into a normal fifteen-minute turn. A pending handoff blocks early
retirement. A replacement must be the exact confirmed successor run; otherwise
retirement requires a fresh surplus beyond the audience target. Accepted requests
retain their own deadlines while the publication drains. These guards do not
explain a published turn ending in under fifteen seconds; a startup, publication,
or cleanup failure needs its own evidence.

The fixed 200-slot campaign has no spare volunteer after every slot is hosting.
The seed stops after three participants verify and is not a hold-time spare.
Each slot closes its old turn before navigating to volunteer again. Thus a
replacement cannot become ready before its slot's old publication ends:

```text
slot              old publication        new publication
 |                       |                       |
 |---- stop ------------>|                       |
 |<--- joined drain -----|                       |
 |---- navigate, volunteer, copy, publish ------->|
 |<---------------- independent verification ----|
        <--- a real gap in the 200-host count --->
```

At three seconds between starts, 200 successful attempts span 597 seconds before
startup and verification delays. Adding the five-minute hold gives 897 seconds
from the first attempt. Normal turns become replacement-eligible 660 seconds
after publication and expire at 900 seconds. Even the ideal schedule has almost
no expiry margin; failures, startup variation, and verification rounds can put
the hold across turnover. This is not proof that every ideal five-minute hold
must cross expiry, but once it does, the fixed slots cannot maintain 200 during
replacement. A strict continuous-200 claim across turnover needs an explicitly
approved spare/overlap model, not hidden extra publishers, longer turns, weaker
verification, or ignored gaps. Twenty-second rounds sample availability rather
than proving continuous coverage. The current campaign must count observed gaps
as failures.

Audience loss is separate: leases on an absent run are not live demand. A
confirmed closed run permits reassignment at the next fixed heartbeat slot;
without that proof the UUID stays fenced until its possible old lease expires
(up to six minutes plus the request budget). This avoids double-counting after
a lost reply, but it can reduce acknowledged demand and the gossip target during
turnover. Do not raise the offered audience or move leases early to conceal it.

### measure a handoff

To check just the instruments, run `mise exec -- task js:keepalive:measurement-check`.
It uses Chrome, compressed fixture files and a loopback server. No publisher or
provider account is needed.

The separate `js:keepalive:handoff` task requires an empty fleet and
actually starts browser publishers. For an approved run, pass `SITE`, `START`,
and `REPORT=/path/to/new-report.ndjson`. `PEER_PROXY` optionally places the
second browser on a different network. Both site origins must serve the same
instrumented build. Without `REPORT`, events go to stdout.
For production, use `SITE=https://keepthisalive.com`,
`START=https://start.keepthisalive.com`, and `APPROVE_PRODUCTION_LIFECYCLE=1`
only after that lifecycle check is approved. It deliberately stops the final host.

Each line has a run-local ID, epoch milliseconds and a scenario phase:

- `turn`: times for volunteering, invitation, copy, hash verification and
  publication; the first independent response from the exact publisher URL
  with the expected service run ID, file size and SHA-256. A seed has no
  invitation. Incomplete turns retain available milestones. Count encoded HTTP
  bytes from Chrome network completion events separately from decoded manifest
  bytes; use only `completeWireSample: true` for whole-copy comparisons. This
  is not socket overhead, provider egress or a billing measurement.
- `hosts`: every 20 seconds, probe the harness's current participants. Count
  distinct publisher identities that supplied a verified file for their current
  run during that round. This is neither a gossip estimate nor an enrollment count.
- `visitor`: a separate Chrome context fetches fresh HTML and JavaScript from
  the public proxy and verifies both. `VISITOR_INTERVAL_MS` defaults to 2,000;
  slow samples skip slots instead of catching up in a burst. Deliberate final-host
  outage is recorded separately. The summary includes failures, skipped slots
  and p50/p95/p99 for successful page-plus-script loads. It also summarizes
  invitation-to-verified latency and complete HTTP copy sizes for successful
  volunteer handoffs, excluding seed turns.
- `infrastructure` (optional): `METRICS=/path/to/queries.json` samples a
  Prometheus-compatible instant-query endpoint every 15 seconds. Provide
  one aggregate query per measurement for the **test** deployment. Missing,
  ambiguous or non-finite results are `null`, not zero. Example for an isolated
  metrics store:

  ```json
  {
    "endpoint": "http://127.0.0.1:9090/api/v1/query",
    "queries": {
      "ingress_connections": "sum(tnl_ingress_connections)",
      "relay_a_publishers": "sum(tnl_relay_publisher_connections_ready{job=\"relay-a\"})",
      "relay_b_publishers": "sum(tnl_relay_publisher_connections_ready{job=\"relay-b\"})",
      "relay_streams": "sum(tnl_relay_visitor_stream_slots_occupied)",
      "capacity_rejections_per_s": "sum(rate(tnl_admission_rejections_total[2m]))",
      "forwarded_bytes_per_s": "sum(rate(tnl_ingress_forwarded_bytes_total[2m]))",
      "oldest_routing_snapshot_age_s": "time() - min(tnl_ingress_service_routing_observed_timestamp_seconds)",
      "pool_acquire_s_per_s": "sum(rate(tnl_database_pool_acquire_duration_seconds_sum[2m]))"
    }
  }
  ```

  Match the job labels to the deployment. Add queries for machine CPU/memory,
  routing-refresh duration, database lock waits and Worker requests when those
  series are available from the deployment's monitoring. Snapshot age and
  pool acquisition time are not substitutes for refresh duration or lock waits.
  For a remote endpoint use HTTPS; supply an optional read-only bearer token
  through `KEEPALIVE_METRICS_TOKEN`. Reports contain query names and numeric
  values, not upstream labels, URLs, tokens, IPs, invitations or raw errors.

### coordination without external services

```sh
mise exec -- task js:keepalive:coordination \
  HOSTS=500 MINUTES=10 SCENARIO=growth SEED=1 REPORT=/path/to/new-report.json
```

The simulation runs production `Gossip` and `maybeStart` decisions, with JSON
serialization and validation on a virtual network. It does not start browsers,
call control, use Docker, or load ingress and relays.

- `SCENARIO`: `growth`, `loss` (25% abrupt loss), `partition` (two minutes), or
  `turnover` (normal 15-minute turns). Use `MINUTES=30` for repeated turnover.
- `HOSTS`: 3–1000 initial hosts, introduced over one minute.
- `LATENCY_MS`: 1–1000, with deterministic jitter; `LOSS`: 0–0.5 per direction.
- `SEED`: repeatable randomness.
- `DISCOVERY`: `shared` supplies an optimistic fresh shared-address report every
  27–33 seconds, matching the browser's periodic rediscovery cadence but not the
  Worker's cache. `none` tests loss of this discovery path. Turnover results without
  rediscovery must not be reported as the normal system's behavior.
- `DEPARTURE`: `current` uses production departure selection. `insertion` replays
  the earlier first-three-peers selection for a controlled comparison.
- `POLICY`: `visitors` uses production recruitment. `capacity` applies the proposed
  rule only inside the simulation and requires both `READER_BYTES_PER_SECOND`
  (synthetic total offered reader demand) and `SAFE_BYTES_PER_HOST` (fixture budget).
  Synthetic byte observations are proportional to each view's reader estimate,
  not measurements of real browser delivery.

Reports contain settings, source hashes, JSON bytes, exchange failures, joins,
departures, and 15-second distributions of roster and audience views. A recruitment
safety limit retains a partial report and exits unsuccessfully. Failure counts
include dead-peer probes; they are not page-load failures.
JSON totals count serialized attempts and replies, including requests that a
virtual link cannot deliver. They are not measured wire bytes or provider egress.
With `REPORT`, the task also writes `REPORT.checkpoints.ndjson` as each sample is
taken, so a crash does not erase all observations. An `end` record is required to
call a checkpoint stream complete. The simulator releases retired gossip owners
and stops with a failed partial report around 50% of its V8 heap limit, leaving
room for old-space pressure and recording the result.
A `harness_memory_limit` outcome is a generator bound, not server or browser
capacity evidence.
Run `mise exec -- task js:keepalive:coordination:check` to check complete reports
and failed memory-bounded reports in separate low-heap processes.

Reader placement is an explicit fixture: 50 readers per initial host, instantly
redistributed as membership changes. It does not model lease expiration or
audience sampling. The turnover fixture supplies a volunteer at each donor tick
and a fixed 30-second startup, not a measured browser startup or a real HTTP
invitation confirmation. It retains the production 12-second confirmation receipt
before early donor departure, the worker's 0–5 second replacement jitter, and its
fresh-surplus retirement check without requiring a replacement. Pending copies
block early retirement, and startup and confirmation deadlines cannot outlive
their donor's turn. Natural turn
expiry sends final reports; the loss scenario does not. Test real admissions
separately. Earlier reports without these lifecycle paths are superseded fixture
results, not evidence that the real worker cannot reduce surplus capacity.

### reader and connection load

Check the generator before a live run:

```sh
mise exec -- task js:keepalive:load:check
```

This runs the public load task against compressed loopback assets, checks fresh
and reused connections, and proves corrupt transfers remain failures. It also
runs two copies of the bundled regional reader on loopback, checks their combined
arrival count, and disconnects the controller during a held response to check
joined cancellation.

For an already-running, approved production fleet, started through
`https://start.keepthisalive.com`:

```sh
mise exec -- task js:keepalive:load:readers \
  SITE=https://keepthisalive.com ALLOW_PRODUCTION_LOAD=1 \
  MANIFEST=/path/to/pinned-release.json RELEASE=EXPECTED_RELEASE_ID \
  REPORT=/path/to/new-report.ndjson RATES=1,5,10 SECONDS=60
```

The task verifies the pinned HTML then JavaScript within one six-second budget
per scheduled open. It uses HTTP/1.1, not Chrome rendering or HTTP/2. `WORKLOAD=connection`
fetches only the small HTML asset; `CONNECTIONS=reuse` enables keep-alive instead
of the default fresh connections. A direct `TARGET` must be an exact production
publisher origin with its expected service `RUN`. `CONCURRENCY` bounds in-flight
opens. `METRICS` enables the infrastructure observer described above.

The schedule does not slow down when requests fail. Late, capacity-limited, and
canceled slots remain in the denominator and are never replayed. Each stage
reports attempted and scheduled work separately. All stages run through ordinary
failures; the task exits unsuccessfully if any stage completes less than 99% of
scheduled opens within the deadline. Interrupted runs are incomplete.

The task records transfer status, TCP/TLS/header timing, encoded response-body
bytes, decoded verified bytes, connection reuse, and generator CPU/memory/event-loop
delay. Encoded body bytes exclude HTTP headers and TCP/TLS framing; they are not
provider billing measurements.

The hosts and readers use production tnl servers. The static start page is only
for bootstrapping hosts, not the reader load target.
This task caps shared-backend load at 10 arrivals/second and stops if the
independent tunnel probe fails. It does not start or stop publishers: the fleet
owner must block certificate issuance, collect server monitoring through the final
load minute, and verify every endpoint offline at teardown. Deliberate saturation,
higher-rate server capacity tests, and server fault injection require an isolated
backend and its own resource limits.

### regional production reader campaign

`js:keepalive:load:campaign` is a separate, explicitly approved production mode.
It does not relax the existing reader task's ten-arrival limit. Both modes attach
to an existing production browser fleet; neither owns enrollment, turns, certificate
issuance policy, publisher revocation, or browser teardown.

Copy `campaign.example.json` outside the checkout and replace the release,
server digest, and reader instance IDs with the reviewed values. Rates are
**global**, not per worker. Integer weights partition the original arrival slots;
late or canceled work stays in its regional denominator and is never replayed.
The example is a small reader smoke check with a fifteen-minute quiet period,
not proof that autoscaling or browser turnover was exercised.

Start `scripts/load-infrastructure.ts` in `tnl.dev` first. Pass its private NDJSON
file through `INFRASTRUCTURE_REPORT`. The campaign requires fresh coverage of both
regions and all seven serving pools, recent ECS CPU/memory samples, and the
selected digest on every observed serving task. Missing coverage, stale samples,
an independent uptime failure, or a failed reader ends new work.

From inside the regional worker owner's controller command:

```sh
mise exec -- task js:keepalive:load:campaign \
  CONFIG=/private/campaign.json MANIFEST=/private/release.json \
  REPORT=/private/new-reader-report.ndjson \
  INFRASTRUCTURE_REPORT=/private/infrastructure.ndjson \
  APPROVE_PRODUCTION_CAMPAIGN=1
```

The owner supplies `KEEPALIVE_LOAD_WORKERS`. Reader code is bundled from this
checkout and runs over pinned SSH connections on the selected reader machines.
No AWS or control credential is sent to them. All readers wait for one start
barrier. Losing stdin or fifteen seconds of controller heartbeats cancels and
joins the reader; every job also has its original session deadline.

The configuration bounds total scheduled arrivals, decoded HTML-plus-script
bytes, per-reader concurrency, rate (at most 100 opens/second), and duration
(at most 150 minutes). These are workload limits, not dollar billing limits.
Probe requests, HTTP framing, retransmission, peer traffic, and browser copies
are additional. Price those separately before approving a run.

Every fifteen seconds a reader also makes a fresh nonce-bound path check.
Each reader must pass one before the shared start barrier. Missing ingress/relay
regions or a non-browser publisher path blocks the campaign; upgrade and qualify
the serving release and production build before using this mode. Later path-check
failures stop new work.
It records the observed Cloudflare location, ingress and relay regions,
transports, slot, run, and transport RTTs. These are separate diagnostic requests,
not the paths or timings of preceding asset loads. Unavailable observations are
unknown, not inferred from the reader's region.

Keep the infrastructure observer running through browser cleanup and capture
its final samples before stopping the worker owner. A completed reader report
does not establish publisher cleanup, complete autoscaling, or readiness for a
larger stage. Review each pool's scale decision, task/host startup, first verified
traffic, discovery withdrawal, drain, and return to baseline separately. CPU and
memory policies may not react before a connection or stream limit is reached.

`recruitment.ts` contains an observation-only capacity rule for comparisons. Its
tests use fixture budgets, not production capacity claims. No serving or
recruitment behavior changes until calibration establishes a safe per-host budget.

## scale qualification

Each host offers one invitation at a time. It aims for at least three hosts,
then roughly one per 50 observed visitor tabs. Peer counts are approximate.
Two browsers on the same network can hand off. If a volunteer disappears, the
invitation expires. The donor checks the replacement at its exact publisher
address before finishing a handoff. The Worker checks the donor's invitation
before requesting a one-use enrollment key. Returning identities can reuse
their existing grant.
On departure, the donor sends its final report to the confirmed successor first,
then peers expected to remain beyond the replacement window. This remains
best-effort work with at most three recipients and a one-second deadline; older
departing peers are only fallback recipients.
Routine gossip prefers fresh, non-suspect peers in three of every four probe
slots. The fourth includes quiet peers so suspended hosts can recover. If no
fresh peer is known, every slot can try quiet peers.

For an existing coordinator-backed deployment, stop new turns on the old
release and let active turns drain (including the one-hour first host) before
applying the Worker migration that retires its old reservations.

Volunteer selection uses finite requests with 5–15 second retry jitter. Peer
responses request connection closure, including HTTP/2 GOAWAY, so random probes
and presence reports do not retain idle relay streams. Tabs report on arrival
and renew about every two minutes. The counting host drops a tab six minutes
after its last check-in; other hosts can see an older count.

At an estimated 20,000 tabs, hosts start counting a stable one-in-four
sample. They count each sampled tab as four and return to counting every
tab when their estimate drops to 10,000. Tabs outside the sample can still
volunteer. They read the latest count at the edge instead of opening a tunnel
for each renewal. If the edge has no fresh estimate, they contact a counting
host. The estimate can be high or low; it also affects how many volunteers
are invited.

If a presence request loses its connection before headers arrive, the tab tries the same
host once more within the original five seconds. Both attempts refresh one
tab lease. Startup allows three minutes; replacement begins four minutes before
the turn ends.

Qualify 3, 10, 30, 100, 300, then 1,000 hosts. At each stage measure open visitor
connections, gossip bytes, startup time, bundle transfer and verification,
browser memory, relay load, and capacity rejections. Run multiple replacement
cycles, a volunteer surge, slow transfers, and loss of either relay service.
Count visitors separately from hosts. Configuration ceilings and simulations
are not proof of real-browser throughput.

Allow at least two minutes at each checkpoint when testing the normal check-in
rate. At 100 hosts and 50 tabs per host, that's 5,000 check-ins in two minutes.
Report shorter intervals separately as stress tests.

### match a failure before HTTP

For a Node probe that opens a fresh HTTPS connection, call `newVisitorProbeTag`
from `connection-diagnostics.ts`. Pass its `ALPNProtocols` to `https.request`
and keep `clientHelloId` with the transport timings if the probe fails. The
publisher still negotiates HTTP/1.1. Do not reuse the tag or save raw TLS data.

Search ingress logs for `client_hello_id`. On a match, use
`visitor_connection_id` and `publisher_connection_id` to find the relay
attempt and the browser's `publisher visitor` or `publisher http request`
console line. For example, `last_progress=application_entered` with no
`headers_ms` means that the request reached the handler, but the publisher
did not start response headers. An EOF in a later hop does not locate the
failure on its own.

An ingress failure before it reads the ClientHello cannot be matched this way.
Check `tnl_ingress_early_closes_total` for the reason and
`tnl_diagnostic_samples_total` for logs dropped by the sample budget.

For a control watch `503`, search separately for its response `request_id`
in `request_ids`.
