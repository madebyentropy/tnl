# contributing

Use [architecture](architecture.md) to find the code and [AGENTS.md](AGENTS.md)
for repository rules.

## get set up

Install [mise](https://mise.jdx.dev), then run from the repository root:

```sh
mise trust
mise install
mise exec -- pnpm install --frozen-lockfile
mise exec -- uv sync --frozen --project packages/py
```

Run repository commands through `mise exec --` to use the pinned tools.

## check your change

Run the checks for the code you changed:

```sh
mise exec -- task go:test
mise exec -- task go:lint
mise exec -- task js:check
mise exec -- task py:check
mise exec -- task connect:check
```

For one Go package or test:

```sh
mise exec -- task go:test:focused PACKAGES=./internal/publisher/target RUN=Test
```

For a race-sensitive test, add `FLAGS='-race -shuffle=on' COUNT=10`.
Keep tests beside the code they check.

### fuzzing

Run every native Go fuzz target in the root module:

```sh
mise exec -- task go:test:fuzz
mise exec -- task go:test:fuzz TIME=10m
mise exec -- task go:test:fuzz PACKAGES=./internal/relay FUZZ='^FuzzSTUNBindingResponse$' TIME=10m
```

Go discovers the targets, including external test packages, under the current
platform's build constraints. Adding a `Fuzz…` test needs no Task or CI entry.
Separate Go modules and WASM-only targets are not part of this native suite.
`TIME` is per target: whole seconds or minutes, from `1s` through `30m`, with
a default of `15s`. `SHARD=1/4` selects one of four target shards. An empty
selection or failed target fails the command; independent targets still run.
Use `REPORT=/absolute/path` to retain target logs, progress, and saved inputs.

Pull requests run every target for 15 seconds across four GitHub-hosted Linux
shards. Daily runs use two minutes per target at 08:00 UTC; manual campaigns
default to ten minutes per target. Both use the dedicated Linux runner on `main`,
one shard at a time. Normal Go tests replay seeds without generating mutations.

Use the [reference benchmark runner](#reference-benchmarks) for both campaigns.
Trusted nightly and manual campaigns run by default after the workflow reaches `main`.
CI uses the same pinned mise action on self-hosted and hosted workers.
They share the `tnl-performance-machine` workflow concurrency group with
benchmarks and never cancel a running campaign. PR runs use a separate group;
PR code never runs on this machine. GitHub may delay scheduled starts.

Scheduled runs retain exploration corpora for later campaigns. PRs can restore
those trusted caches but cannot publish them. Run artifacts retain logs and any
minimized failures for 30 days. A scheduled failure opens an issue assigned to
`0xcadams`, or comments on the existing open issue, including setup failures and
timeouts. Successful runs are quiet and do not automatically close failure issues.

Copy a downloaded reproducer into its package's `testdata/fuzz/<target>/`
directory, then replay it with
`task go:test:focused PACKAGES=./path/to/package RUN='^FuzzTarget/<input-hash>$'`.
Keep confirmed inputs as regression seeds.

### other checks

To rerun one CI shard locally, use `task go:test:shard SHARD=1/2` for macOS
or `task go:test:race:shard SHARD=1/3` for Linux race tests. Replace `1` with
the shard number. Each set covers every package and the public SDK example once.
The macOS Keychain integration remains a separate Task target.

Database load tests accept the same `SHARD=1/2` and `SHARD=2/2` selections.
Each shard creates and removes its own PostgreSQL instance.

Test, integration, load, and package-check tasks disable client telemetry with
`TNL_NO_TELEMETRY=1`. Disposable client state must not report to production.
Telemetry tests explicitly enable reporting only with an injected local receiver.
Do not set `CI` just to move local test traffic into a different reporting cohort.

Integration targets build their SDK dependencies by default. Their `:run`
variants reuse an existing SDK build and Python environment. For example:

```sh
mise exec -- task js:build py:sync
mise exec -- task go:test:integration:runtime:shard:run SHARD=1/16
```

To reuse a compiled native test group, commit source changes first, run
`task ci:tests:build GROUP=state`, then add
`BUILD_DIRECTORY="$PWD/dist/ci/go-state"` to `task go:test:integration:state:shard`.
Reuse rejects a different checkout, toolchain, build flags, or modified artifact;
omit `BUILD_DIRECTORY` to compile normally.

`task ci:sdk:build` also prepares checked portable fixture WASM. Add
`PORTABLE_BUILD_DIRECTORY="$PWD/dist/ci/sdk/fixture"` to the `publisher-wasm:run`
or `connector-wasm:run` integration task to reuse it. Omit that setting to compile
the fixture normally; shipped SDK WASM is separate.

Database workloads can use `task ci:tests:build GROUP=state-load` followed by
`task go:test:load:database BUILD_DIRECTORY="$PWD/dist/ci/go-state-load"`.
This group preserves the load tests' non-race build; it does not replace the
race-enabled state integration group.

Inspect server configuration without starting it:

```sh
mise exec -- go run ./cmd/tnld config show --config path/to/tnl.yml
```

The JSON shows resolved values and their source, with credentials redacted.
Explicit settings for another server role are rejected. Split ingress reads its
port inventory from control; it does not need a second copy of those ranges.

Find other checks with `mise exec -- task --list-all`. Integration tasks create
and clean up their own services; they need Docker. Some CLI suites require Linux.
`go:test:integration:deployment-database` also needs `psql` 16 or newer on `PATH`.
Browser tests need Chrome. Hosted Worker tests also need a Wrangler login:
`mise exec -- wrangler login --device --browser=false`.

`task go:test:integration:transport-rtt` checks the first RTT read after more
than a minute idle on real QUIC and WSS sessions.

`mise exec -- task go:test:integration:connector-direct:nat` builds race-enabled
Linux tests and creates disposable NAT routers, control, two relays, and
PostgreSQL. It needs Docker Compose and a Linux Docker engine with nftables,
conntrack, and network-administration capabilities; Docker Desktop can supply
the Linux engine on macOS. The engine must also support the netem qdisc.
Native runtimes run without capabilities.
Use `SCENARIO=easy-easy COUNT=3` for a focused repeat. Bounded evidence is saved
under `bench-results/connector-nat`; private credentials are removed with the lab.
Use `SHARD=2/4` to run one of CI's four balanced groups, or omit it to run all
44 cases. CI reuses the checked Linux daemon build through `BUILD_DIRECTORY`;
local runs compile inside Docker by default. Phase times are printed and saved
with each case's evidence.
See the [fixture](tests/integration/fixtures/connector-nat/README.md) for profiles
and scenarios. The existing loopback direct-UDP suite remains separate.

`task go:test:integration:ingress-peer` checks public HTTP upgrades and PostgreSQL
transactions through ingress, direct UDP, relay fallback, and UDP recovery.
It owns disposable PostgreSQL and runs with the race detector. Use `RUN` and
`COUNT` to select or repeat cases.

`task go:test:integration:ingress-peer:nat` runs seven focused public-ingress cases
in the same NAT lab: default selection, both quality policies, mapping recovery,
relay-path recovery, and UDP-blocked WSS HTTP and PostgreSQL. Select one with
`SCENARIO=ingress-wss-http`; evidence is saved under `bench-results/ingress-nat`.
CI runs these in two shards beside the four unchanged connector shards.

`task go:test:integration:ingress-rtt` checks ingress measurement against a local
TLS endpoint in Go, Python, Node, Bun, Chrome, and the pinned Worker runtime. It
builds the SDK and prepares the locked Python environment. No PostgreSQL,
publisher enrollment, or deployed server is needed. Use
`task go:test:integration:ingress-rtt:run` to reuse both.
The demo's embedded browser probe is generated from `internal/publisher/demo/ingress.ts`
by `task generate`; it shares the SDK implementation and loads no tunnel WASM.

Check first-run setup against real Vite and Next.js development servers with
`mise exec -- task go:test:integration:cli:init`.
`task js:keepalive:test:browser` checks Keepalive's built page in Chrome with
protocol fixtures; it does not need a deployed server.
`task go:test:integration:post-quantum` checks hybrid Node TLS, Go/Node ML-DSA-65
signatures and publisher proofs, and Go/WASM signing in Node and Chrome with the
pinned tools.
`task go:test:integration:websocket` checks Chrome's strict relay traffic,
workerd's strict rejection, and workerd traffic with the public WSS exception.
The `connector-wasm` and `publisher-wasm` integration tasks run all workerd
workflows against disposable relays with `allow_classical_relay_tls` enabled.
A separate credential-free probe records whether workerd can also use strict
WSS; its rejection never skips the workflow tests. The contributor Compose stack
enables the same public WSS exception for local workerd development.
`task go:test:integration:keepalive` checks peer copy, readiness, certificate
transfer, and donor drain through real browser publishers and a disposable server.
`task js:keepalive:coordination` runs an opt-in virtual-time gossip simulation;
`task js:keepalive:coordination:check` checks its complete and memory-bounded reports.
`task js:keepalive:load:check` checks the reader load generator on loopback.
It includes the regional reader program's aggregate scheduling and cancellation;
no AWS resources or production requests are needed.
See [Keepalive checks](demos/keepalive/tests/readme.md) for workload settings and
the separate production-load approval requirements.
`task js:keepalive:worker-evidence` reconciles saved, sanitized Worker records
against measured request IDs offline; it starts no traffic or log subscription.
`task js:keepalive:tcp-capture:check` checks early ClientHello correlation in
isolated Linux loopback with Docker. It starts no production traffic; live
capture has its own explicit approval and peer allowlist.
For edge-only diagnostic changes against an already qualified browser release,
use the pinned-asset build in [Keepalive operations](demos/keepalive/operations.md#load-tests);
the normal Keepalive build also rebuilds browser assets and publisher WASM.
`task js:keepalive:publishers` owns a production publisher run inside the regional
worker owner's command. Its configuration selects the publisher target, reader
rate, run duration, and hold duration; the worker owner stops the EC2 runners.

For example, to check PostgreSQL migrations:

```sh
mise exec -- task go:test:integration:state:shard RUN='^TestIntegration.*Migration'
```

For repeated PostgreSQL interleavings, add `COUNT=10 FLAGS='-shuffle=on'`.
The state target already enables the race detector and owns its disposable database.

To run one state or runtime shard:

```sh
mise exec -- task go:test:integration:state:shard SHARD=1/16
mise exec -- task go:test:integration:runtime:shard SHARD=1/16
```

Run `SHARD=1/16` through `SHARD=16/16` to cover each suite once.
For a focused runtime check, use `runtime:shard:run SHARD=1/1 RUN=...`;
it also accepts `COUNT` and `FLAGS`.

To exercise Fargate activation, rollout and scale-in, select a dedicated
AWS lab profile and region. The lab uses `usw2-az3` in `us-west-2` by default.
For another region, pass `ZONE=<zone-id>` for an Availability Zone that
supports ARM64 Fargate. Use a private artifact bucket and a Docker login
for the same account's `tnl-integration-lab` ECR repository. Mirror the ARM64
PostgreSQL manifest pinned in `development/customer-lab/fixture.yaml` there first.

```sh
mise exec aqua:aws/aws-cli@2.37.11 -- task go:test:integration:customer-lab:postgres ACCOUNT=123456789012 BUCKET=example-lab-artifacts
mise exec aqua:aws/aws-cli@2.37.11 -- task go:test:integration:customer-lab:warm ACCOUNT=123456789012 BUCKET=example-lab-artifacts
```

Both create billable resources. `postgres` starts at zero. `warm` checks
that a fresh service reaches its minimum and keeps extra capacity across
a CloudFormation deployment. Each task builds the Linux binaries, runs
PostgreSQL and HTTPS through the integration in an isolated VPC, then removes
its two stacks, retained certificate bucket and temporary image tags.

To time the first authenticated PostgreSQL query and verified HTTPS response
from zero, or measure Fargate startup separately:

```sh
mise exec aqua:aws/aws-cli@2.37.11 -- task go:test:integration:customer-lab:activation ACCOUNT=123456789012 BUCKET=example-lab-artifacts
mise exec aqua:aws/aws-cli@2.37.11 -- task go:test:integration:customer-lab:ecs ACCOUNT=123456789012 BUCKET=example-lab-artifacts
```

Both create billable resources. Set `SAMPLES=2` through `12` (default 6).
`activation` starts each task through the customer Lambda. `ecs` starts
each task directly and runs capacity tests on the last one. For `ecs`,
set `CPU=256`, `512` or `1024` (512, 1024 or 2048 MiB). See the
[lab notes](development/customer-lab/ecs.md) for what each timer measures.

To check concurrent certificate renewal separately, use the lab profile and
region. This creates and removes one private S3 bucket:

```sh
mise exec -- task go:test:integration:customer-lab:certificates ACCOUNT=123456789012
```

Measure shared peer and visitor memory in native Go and JS/WASM:

```sh
mise exec -- task go:test:load:peer-resources PEERS=1 VISITORS=96
```

The measurement includes both peer endpoints and idle or buffered visitor streams.
It excludes outer relay transports, target sockets, and the JavaScript host.
Measure real QUIC and WSS outer transports separately with
`task go:test:load:transport-resources SESSIONS=8 STREAMS=16`. This includes both
endpoints, TLS listeners, and idle peer streams; it excludes inner peers and
application connections.
`task go:test:load:ingress-peer-resources VISITORS=96` measures the native
separated topology with visitor TLS and target sockets, using disposable
PostgreSQL. Its process totals include control, ingress, both relays, the
publisher, and fixture workers; PostgreSQL and kernel buffers are separate.

Compare connector UDP changes with `task go:test:load:connector-udp DURATION=5s`.
It measures 256-byte and 64-KiB echo exchanges on one and 16 connections under both
path policies, then checks fallback and recovery on the original target sockets.
Use `RUN='^TestLoadConnectorUDPDirectTCP$'` for the same target over plain TCP.
Use `RUN='^TestLoadConnectorUDPStreaming$' STREAM_BYTES=8388608` for upload, download,
and full-duplex streams. Select `direct-tcp` for plain TCP, `quic-streams` for
one shared QUIC connection, or `direct-quic` to include both local TCP legs.
Compare those with `auto`, `prefer-direct`, and `relay-only`. For example,
`RUN='^TestLoadConnectorUDPStreaming$/^direct-quic$/^direction=b$/^workers=16$'`
selects the 16-stream duplex QUIC control with both TCP legs.
Every stream checks exact byte counts, hashes, half-closes, and final bytes.
Reports include process CPU and allocations for the entire in-process topology.
The direct UDP windows block relay packets. The relay-only window disables direct
delivery at both ends and verifies relay data. Use identical workloads and toolchains,
alternate comparisons without competing checks, and retain every raw result.
`CPU_PROFILE`, `HEAP_PROFILE`, and `BLOCK_PROFILE` accept absolute output paths;
profiled timings are diagnostic, not final performance qualification.

For complete shared-service publisher workflows:

```sh
mise exec -- task go:test:load:database RUN='^TestLoadSharedPublisherCompleteWorkflow$' WORKFLOWS=32 DELAY=5ms
```

`WORKFLOWS` and `START_PARALLEL` default to 32. The burst and paired-cohort
cases keep watches and renewals running across sibling startup and replacement.
`CONTROLS` selects one or two serving pools; `POOL_CONNS` selects 8, 16, or 32
connections per pool while lifecycle admission stays at six calls per control.
`DELAY` adds time after each successful database command; it does not emulate
network RTT. State comparisons share one bounded pass per control. Separate HTTP
integration covers actual request batching; neither suite qualifies visitor transport.

For isolated enrollment-count and publisher-key query profiles:

```sh
mise exec -- task go:test:load:database RUN='^TestLoadPublisherHistoryLookups$' RETIRED_PUBLISHERS=10000 CONTROLS=1
```

Repeat with `RETIRED_PUBLISHERS=100000`. These profiles keep two target members
and add synthetic revoked publisher, key, and member history. They record the
actual named queries, plans, lookup times, and fixture insertion times; they do
not run visitor traffic or publisher turnover.

To include a new enrollment for every publisher and continuous audit reporting:

```sh
mise exec -- task go:test:load:database RUN='^TestLoadSharedPublisherReportingWorkflow$' WORKFLOWS=32 CONTROLS=1 POOL_CONNS=8 AUDIT_EVENTS=16 RETIRED_PUBLISHERS=100 ORDINARY=true POOLER=true DELAY=5ms
```

`AUDIT_EVENTS` selects 1–256 events per report. `RETIRED_PUBLISHERS` creates
closed runs, revoked publishers, keys, and enrollments before measurements begin;
it does not increase the live population. `ORDINARY=true` disables prepared
statements. Reports keep their five-second deadline and have no traffic-loop
retries. A separate replay checks duplicate handling, and the test verifies
acknowledged events after cleanup.
Stage reports include client statement and exchange counts, pool acquisitions,
and time waiting for and holding connections, including failed calls. These
counts exclude work inside PostgreSQL triggers.

`POOLER=true` puts serving pools behind a digest-pinned PgBouncer in transaction
mode, with a shared 45-backend limit per database and no reserve pool. Migrations
and fixture checks use a separate direct connection. For the smaller race-enabled
one/two-control and prepared/ordinary matrix:

```sh
mise exec -- task go:test:integration:state:pooler
```

The state shard and pooler tasks default to `TIMEOUT=20m` for the complete
workflow matrix. Override `TIMEOUT` for repeated runs; individual request and
workflow deadlines stay fixed.

## reference benchmarks

```sh
mise exec -- task bench:quick
mise exec -- task bench:profile PROFILE=udp-relay-only
mise exec -- task bench:full
mise exec -- task bench
mise exec -- task bench:test
```

`bench:quick` runs one HTTP and one automatic connector workload. The required
PR load check runs it on hosted Linux. Delivery must pass; timings are informational.
`bench:profile` runs one named workload. These checks verify delivery once and
write `quick.json` or `profile.json` for diagnosis. Only a complete reference
run produces `run.json`. `bench:full` runs all 16 workloads three times.

`bench` runs `web32`, `web256`, `postgres`, and `udp-auto` three times. Allow
about 40 minutes for `bench` and 3½ hours for `bench:full`, with no competing
builds. Both use Docker to run separated, resource-limited Linux processes against
disposable PostgreSQL and a local CA, without the race detector. Results appear under `bench-results/`;
the CI history is shown at [tnl.dev/docs/benchmarks](https://tnl.dev/docs/benchmarks).

Register one organization-level Linux runner with the `tnl-benchmark` label.
Restrict its runner group to this repository and to `benchmarks.yml` and
`fuzz.yml` on `refs/heads/main`. PR jobs run on GitHub-hosted workers.
Use a dedicated VM with fixed CPU and memory, its own Docker Engine and Compose,
and no access to the host's Docker socket, files, or private networks.
The four nightly workloads start at 09:17 UTC each day. Choose `full` in
the manual Benchmarks workflow for all 16. Both share a
non-cancelling workflow lock with the 08:00 UTC fuzz campaign, so they cannot
overlap even when GitHub delays a start or a maintainer starts a manual campaign.

Install a private benchmark publisher GitHub App on this repository with
contents-write permission. In the `benchmark-publishing` environment, allow only
the `main` branch, set `BENCHMARK_APP_CLIENT_ID`, and store the app key as
`BENCHMARK_APP_PRIVATE_KEY`. A writer ruleset for `bench` must allow only that app;
keep signed-commit, deletion, and force-push protections in a separate ruleset
with no bypass.

Correctness checks always apply. Timing and throughput comparisons start
report-only. Qualify at least three unchanged-commit nightly runs against
the 10% budget before setting `BENCHMARK_V4_GATE_ENABLED=true`.
See [the workloads and qualification rules](scripts/benchmarks/README.md).
Nightly runs compare with the latest passing main measurement from the same
environment. Once enforcement is enabled, regressions above 10% fail the nightly
run, not PR checks. Failed main measurements remain visible but never
become a passing baseline. A changed machine or toolchain needs a new main run.
The runner has read-only GitHub access; a separate hosted main job publishes
`results.json` (nightly) and `full.json` (on demand) on `bench`. Its GitHub ruleset requires signed commits and blocks
deletion and force pushes without blocking the publishing job's direct updates.
Scheduled failures open or update an assigned issue, including setup failures and
timeouts. Logs and partial measurements are retained for 30 days.

## edit generated sources

Edit the source, then regenerate and format:

```sh
mise exec -- task generate
mise exec -- task format
```

```text
contracts/                 -> HTTP APIs and validators
state migrations + queries -> SQL access code
internal/config            -> configuration schema and SDK types
```

Generated file headers name their source. [Generation tasks](tasks/generate.yml)
list the full pipeline. `pkg/protocol/tunnelv1` is handwritten.
Go embeds `internal/client/project/loader.ts` directly, so edits to the loader
do not need generation.

After editing HTTP contracts, run `mise exec -- task openapi:lint`. Redocly checks
all eight APIs against their declared OpenAPI version, validates references, path
parameters, security requirements, and schema consistency, and checks examples
(including formats) and reference links. Rules live in `contracts/redocly.yaml`.
The check assembles source fragments in memory and resolves references offline.
CI runs this before checking generated files. Use `task generate:test` for
generation-tooling tests.

Add numbered SQL migrations and test supported upgrades with existing data.
Rewriting an initial migration and its pinned hash requires an explicitly
approved schema reset under [AGENTS.md](AGENTS.md#stability).

`task format-check` is read-only. `task generate-check` regenerates and compares
with `HEAD`; commit intended generated changes first.

For Markdown-only changes, format just the edited files:

```sh
mise exec -- pnpm exec oxfmt --write contributing.md
mise exec -- pnpm exec oxfmt --check contributing.md
```

## work on the feedback toolbar

To work on the feedback toolbar without a server or sign-in:

```sh
mise exec -- task js:toolbar:dev
```

Open the local URL Vite prints. The sample chat app uses local canned replies;
**Settings** contains the theme toggle and **Reset feedback**.
Edit `internal/publisher/toolbar/*.tsx` or
`toolbar.css`; changes appear automatically. CSS updates keep the current draft;
component updates remount the toolbar; reopening feedback restores tab-local edits.
Saved mock feedback survives both updates
and page reloads. **Reset feedback** or restarting Vite restores the sample threads.
The playground uses mock accounts and feedback, not real authorization or storage.
Mock sign-in belongs to each browser session. Feedback is shared between sessions.
The Preact aliases in Vite, Vitest, and the production build must agree: Base UI
and TanStack use `preact/compat`. Vitest also aliases the external-store shim,
whose CommonJS imports otherwise bypass its React alias. Floating UI
positions text selections and annotation pins. Browser validators are generated
as Zod Mini. The Base UI patch in `patches/` adds missing type imports only;
`react-compat.d.ts` maps React type names to Preact without skipping strict checks.
Retain the Shadow DOM, menu, selection, and mobile keyboard browser assertions
when updating these dependencies.

Run the feedback journeys in installed Chrome:

```sh
mise exec -- task js:toolbar:test
mise exec -- task js:toolbar:test FLAGS='--project=desktop --grep "element comment"'
mise exec -- task js:toolbar:test FLAGS='--ui'
```

These Playwright tests use the committed `toolbar.js`, so run `task generate`
after changing toolbar source. Each test gets a fresh browser context and mock API;
desktop and touch viewports cover posting, drafts, account actions, and moving
annotations. The playground tests cover its chat/composer flows, Settings integration,
and scrolling layout, not router or theme-library internals.
Use request gates and web-first assertions instead of sleeps. CI runs the same
suite through `task js:test:browser` and uploads traces, screenshots, and the HTML
report on failure. Open a local report with `mise exec -- pnpm exec playwright show-report`.

To visit it from another machine, run this in a second terminal:

```sh
mise exec -- task js:toolbar:publish
```

This builds `./tnl` from this checkout and uses `tnl.config.ts` to publish the
playground on port 5174 with access for the `tnl-dev` team. Sign in to tnl first. Restart Vite
with the printed hostname allowed:

```sh
mise exec -- task js:toolbar:dev HOST=the-printed-hostname
```

Keep both commands running. The HTTPS URL supports hot reload too. The published
preview requires real browser sign-in; toolbar accounts and feedback remain mock
data. If the public URL shows access denied, open
`/__tnl/team/login?return=%2F` on that hostname to sign in.

## try the local stack

With Docker running:

```sh
mise exec -- task local:up
mise exec -- task local:trust
mise exec -- task local:login
mise exec -- task local:tnl -- team current
```

`local:trust` adds development certificates to the macOS login keychain.
State lives in `.local/`. `local:down` stops the stack and keeps its data;
`local:reset` removes the data, containers, volumes, and local trust.

The containers share a PostgreSQL Unix socket; the host's optional database
connection stays on loopback port 25432. Check the socket and migration path
without changing local state or keychain trust:

```sh
mise exec -- task go:test:integration:local-compose-database
```

## build packages

```sh
mise exec -- task package
```

This builds and checks native archives, npm packages, and Python wheels.
The npm step lints the packed launcher with `publint`, then installs the tarballs
with npm and pnpm to check the CLI and SDK.
All include `LICENSE`, `NOTICE`, and `THIRD_PARTY_LICENSES.txt`. Add dependency
licenses only to `THIRD_PARTY_LICENSES.txt`.

To check the AWS integration build, run `mise exec -- task release:aws:check`
with Docker Buildx. Inspect the ARM64 image, both Lambda archives and
`console.yaml` in `dist/aws/`. The example uses two regions and needs no AWS
credentials. `task package` replaces `dist/`.

For publishing, use the [release skill](.opencode/skills/release/SKILL.md).

## send a pull request

Open a PR for each change. Use semantic commit messages and a title such as
`fix: reconnect after a relay restart`. Explain what changes, why, and which
checks passed.
