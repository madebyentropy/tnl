# ingress peer consolidation

Work for draft [tnl #214](https://github.com/madebyentropy/tnl/pull/214) and
[tnl.dev #641](https://github.com/madebyentropy/tnl.dev/pull/641).

Started 2026-12-10 from `0xcadams/ingress-peer-paths`. This file records implementation,
assertion migrations, checks, and unresolved work. A checked item has implementation
and the evidence recorded below; an audit recommendation alone does not complete it.

## contracts to preserve

- One inner peer per ingress process run and publisher service run. Delivery changes
  retain visitor streams, visitor TLS, target sockets, and the no-replay boundary.
- Default `auto`, optional `prefer-direct`, ongoing quality probes, and real WSS
  recovery for native and portable publishers.
- Independent public/connector access and direct/relay delivery; independently
  measured peer and hop RTTs; ordinary HTTP diagnostic headers.
- Visitor capacity on each usable relay, exact current-visitor restoration before
  activation, and setup/retirement charged through physical cleanup.
- Exact authority, assignment, source, expiry, half-close, final-byte, and joined
  cleanup guarantees. Keep existing public APIs and approved header changes.
- Keep the 96-visitor WSS, PostgreSQL state, browser response, revocation, and
  Keepalive handoff compositions. Preserve Task selectors and test tiers.
- Use the existing NAT lab. Keep production deployments and image pins unchanged.

## implementation checklist

### correctness and runtime owners

- [x] C1: synchronize connector leg renewal and background observation.
- [x] C2: retain failed bootstrap and pruned public-peer cleanup results once.
- [x] C3: retain physical-close failures wrapped in routine termination.
- [x] C4: stamp shared visitor trace ancestry and verify independent visitors.
- [x] C5: separate peer-connection completion metrics from visitor completion.
- [x] C6: give relay peer failures structured scope, reporting, and budgets.
- [x] C7: reject diagnostic connection slots outside 0 and 1.
- [x] C8: align explicit ingress budget validation and generated schema.
- [x] C9: expire native demo observations without additional requests.
- [x] C10: retain original ingress measurement expiry in Keepalive navigation.
- [x] C11: correct scripted overlapping-batch reservation accounting.
- [x] R1: share public visitor admission and retirement.
- [x] R2: share retained capacity-callback lifetime while preserving caller cancellation.
- [x] R3: share relay publisher opening with explicit operation scope.
- [x] R4: share atomic single/batch reservation and retirement accounting.
- [x] R5: centralize clean unsupported-capability classification.
- [x] R6: decode dispatched forwarding headers once; preserve rejection contracts.
- [x] R7: share capability-probe continuation.
- [x] R8: reuse connector control-call cancellation and join machinery.
- [x] R9: share detached directional observation projection.
- [x] R10: share Go HTTP diagnostic codec and active field knowledge.
- [x] R11: share internal TypeScript diagnostic values and conformance cases.
- [x] R12: share control-state IP-policy hashing and projection.
- [x] R13: share purpose-aware ingress relay-opening mechanics where semantics permit.
- [x] R14: review local gate, strict JSON, and explicit observation provenance reuse.

### assertions and fixtures

- [x] T1: move decoder-only truncation matrix below real QUIC setup.
- [x] T2: fold shared-peer framing matrix into existing protocol runner.
- [x] T3: put shared delivery-clock matrix beside ControlDelivery.
- [x] T4: test reservation atomicity/idempotency at its real owner.
- [x] T5: lower pure repair batch/snapshot/fence cases; retain late activation proofs.
- [x] T6: lower source-authority mutations and prove real peer admission separately.
- [x] T7: consolidate public retirement matrix with retained peer map/stream proofs.
- [x] T8: fold duplicate authority expiry coverage, retaining exact deadline equality.
- [x] T9: reduce repeated inner/outer shutdown faults after preserving outer joins.
- [x] T10: move pure observation matrices with their value owner.
- [x] T11: share HTTP diagnostic cases across language consumers.
- [x] T12: strengthen full v2 inspection persistence and reopen assertions.
- [x] F1: share already-open PostgreSQL continuity probe across four compositions.
- [x] F2: share verified-TLS HTTP upgrade and scalable tracked-target fixture.
- [x] F3: share second-ingress startup and routing readiness.
- [x] F4: share signed bootstrap/activation fixture operations.
- [x] F5: reuse SessionTransport in manual inner-session fixtures.
- [x] F6: share narrow NAT/control bootstrap where useful.
- [x] F7: share standard-library-only runtime resource sampling.
- [x] F8: review neutral fault-fixture ownership and certificate/standalone reuse.
- [x] M1: retain rebinding compositions: committed-but-lost initial activation still needs their proof.
- [x] M2: keep all eight carrier-switch compositions alongside the repaired-only owner proof.
- [x] M3: retain long-clock transport compositions and their lifecycle boundaries.
- [x] M4: retain public stream permutations and their revocation assertions.

### SDKs, tooling, docs, and qualification

- [x] S1: replace per-language diagnostic rename inventories with raw-header evidence.
- [x] S2: require eventual directional evidence in native, portable, and Keepalive checks.
- [x] S3: include ingress identity/run in the browser fixture allowlist.
- [x] S4: align campaign acceptance with complete two-direction qualification.
- [x] B1: consolidate ingress budget default ownership.
- [x] B2: remove proven duplicate CI scheduling while retaining standalone Tasks.
- [x] B3: reuse validated fixture WASM builds separately from shipped artifacts.
- [x] B4: consolidate native build planning and checked consumer inventory.
- [x] B5: evaluate reusable load-campaign builds and default propagation.
- [x] B6: share portable host-launch mechanics with distinct workflows.
- [x] B7: share companion coherent-inventory query.
- [x] B8: put dashboard regional ownership beside stable panel definitions.
- [x] B9: share Keepalive campaign subprocess mechanics where lifetimes permit.
- [x] B10: verify exported metric vocabulary completeness.
- [x] D1: bind serving capability to the pinned serving release.
- [x] D2: update canonical public docs and publication-order evidence.
- [x] N1: add focused ingress direct, quality, mapping, UDP-blocked WSS, and recovery
      compositions to the existing NAT lab; preserve all 44 connector cases.
- [x] Q1: replace obsolete QUIC-loss termination expectation with same-stream WSS proof.
- [x] Q2: diagnose and fix relay-kill recovery failures.
- [x] Q3: diagnose sibling-preparation controls=1/tcp failure.
- [x] Q4: diagnose macOS last-relay restoration failure.
- [ ] Q5: run affected routine, integration, native/portable, NAT, and resource checks.
- [ ] Q6: run formatting, generation, lint, type checks, and remaining required CI checks.
- [ ] Q7: measure actual changes and qualification runtime; update existing drafts.
- [ ] Q8: diagnose CI's steady-phase shared-peer admission stall at 160 requests/second.
- [ ] Q9: diagnose the two-control HTTP/TCP sibling-preparation resets from CI.
- [x] Q10: qualify direct-publisher cleanup with native control-call deadlines.
- [ ] Q11: diagnose the post-QUIC-failure fallback test's cleanup failures.
- [ ] Q12: compare pre-PR connector UDP performance with the final implementation.

## execution record

### 2026-12-10 — start

- Both existing worktrees were clean. Read the repository architecture and
  contributor check/generation instructions.
- The preceding read-only audit reported 272 changed files, +18,395/-997 lines.
  Its last inspected CI had 83 successful checks, 16 failures, and two skipped;
  these are historical observations, not qualification of this implementation.
- Implementation begins with correctness and existing-owner extractions. Work is
  assigned by file ownership so parallel edits do not overlap.

## checks

- First focused ingress race run (`TestSharedPeerVisitorsCarryIndependentTraceParents`,
  setup cancellation, callback retirement, and last-relay restoration; count 5)
  stopped at compilation: an in-flight default-sharing edit introduced
  `ingress tests -> control/state -> config -> daemon/config -> ingress`.
  The configuration owner is correcting that dependency before the retry.
- The import cycle is resolved. The focused ingress race run passed all
  `TestSharedPeer*` cases and the macOS last-relay restoration test (1.752s).
  This includes visitor trace ancestry and the lowered repair checks; one pass
  does not yet explain the historical intermittent restoration failure.
- Two local compilation retries caught a typed span-name mismatch and an unused
  import left by extraction; both were corrected before continuing.
- Full ingress routine suite passed with `-race -p=2` (18.809s).
- The macOS last-slot failure reproduced in 100 race/shuffled repetitions:
  fixture cleanup reset an accepted stream before sending its final frame.
  The fixture now finishes both directions and waits for relay release. All
  100 repetitions passed (3.347s); production failure reporting remains intact.
- IP-policy projection integration passed through disposable PostgreSQL (1.48s),
  including both address families and policy removal on the existing run. Its
  first execution correctly rejected a fixture update through unmanaged-service
  configuration; the test now uses the local project's owning mutation.
- Transport/codec owner passed routine and race/shuffled checks in all three
  packages, plus 134,667 `FuzzReadFrames` executions. Eight decoder-only QUIC
  cases moved to protocol tests; shared framing and delivery-clock runners and
  three `SessionTransport` fixtures retain their assertions.
- Retained-capacity integration review found and fixed duplicate-call cancellation
  cause loss. Focused helper and ingress retirement race checks passed.
- Go diagnostics passed full `httpstream`, demo, and client-state race checks,
  and focused observability checks. Full observability awaits regenerated metric
  vocabulary after concurrent catalog changes.
- TypeScript diagnostics passed 139 focused tests, 45 proxy tests, 31 native
  browser tests, eight Keepalive path browser tests, both typechecks, scoped
  lint/format, bundle budgets, and campaign loopback subprocess qualification.
- Sibling-preparation qualification first hit an unsupported harness `-p` option,
  then an in-flight daemon observation-fixture compile error; neither reached
  the runtime scenario.
- NAT owner passed focused harness race tests and daemon compilation. Seven
  ingress cases are implemented in the existing lab; Docker runs remain pending.
- Connector renewal snapshots and writes now share the peer lock. The background
  observation proof reproduced the old race when that lock was temporarily removed.
  Repaired-only traffic and activation tests passed three race/shuffled repetitions
  (168.507s); lost-reply application strengthening is still pending.
- Publisher admission/retirement, bootstrap cleanup, source authority, exact
  deadlines, and eight-peer WSS replacement tests passed with `-race -p=2`
  (34.718s). Diagnostic caller review then passed focused publisher/observability
  race checks and retired only the two pure matrices covered by the projector.
- Relay opening/accounting, peer-scoped diagnostics, exact trace parents, and
  daemon report-order checks passed focused race tests. Peer completions now have
  their own metric; raw relay-byte accounting is unchanged.
- A silent selected relay consumed the full ten-second admission deadline.
  Each reservation now gets the existing alternate-attempt budget, leaving time
  for the survivor. The regression and repair suite passed five race/shuffled runs.
- Relay-kill load passed at 160 requests/second: 12,800/12,800 fault-phase requests,
  no failures or missed offers, eight held streams surviving, first body after exit
  1.263s, all publisher connections repaired in 34.439s. Steady and shutdown phases
  each passed 1,600 requests. Final sessions, connections, and reservations were zero.
- Sibling preparation `controls=1/tcp` passed (69.88s): 661 requests completed,
  zero failed or canceled; lifecycle/watch/renewal assertions and final cleanup passed.
- Retained-stream qualification passed HTTP and PostgreSQL under both policies,
  96 WSS visitors across repair, last-carrier recovery, both relay restarts, direct
  survival, authority expiry, endpoint/policy changes, and all four capacity
  restoration compositions. QUIC-to-WSS delivered the original response's final
  bytes exactly once, but its recovery-episode assertion timed out; investigating.
- Fixed recovery observation for visitors opened before an episode. Successful
  writes now borrow the current exact-run episode from routing, preserving the
  original source proof and admission. Lower HTTP tests cover no initial episode,
  repeated bytes, and a second loss on the same visitor.
- QUIC-to-WSS passed three race-enabled repetitions (34.80s, 31.19s, 27.16s).
  The target waits for a resumed byte to reach the original visitor before ending
  the response, so readiness cannot start final-byte drain before delivery recovers.
  The one-second drain budget is unchanged. Each repetition recorded one episode
  from actual delivery, kept one target request, and served a new visitor afterward.
- Full race suites passed: ingress 25.346s, publisher service 256.261s,
  observability 22.201s, connector streams 205.544s, daemon configuration 1.544s.
  This includes explicit claim provenance, all cleanup classifiers, lost-reply
  application traffic through the repaired leg alone, and generated vocabulary.
- Ordered generation and complete formatting passed. JavaScript build and typechecks
  passed; its first full test run had a stale NAT workflow assertion and two
  audience tests timing out during concurrent compilation. The workflow assertion
  now checks all four connector and two ingress shards; all 24 focused tests passed.
  Full JavaScript tests/lint still need their clean final run.
- Test harness race checks passed (25.944s) after correcting its exact `tnl-race`
  artifact assertion. Companion AWS checks passed 386 tests (one intentional skip)
  and its typecheck; no production image pins or deployments changed.
- NAT qualification exposed two startup dependency loops and loopback-only relay
  forwarding. Ingress now registers before publication readiness; fault commands
  wait until the harness can service them; internal TCP/UDP forwarding is reachable
  across the NAT. The third seven-case run is in progress, not yet qualified.
- Chrome and workerd publisher qualification passed (222.34s), including both
  directional header exercises, original response continuity through both relay
  losses/repairs, workerd restart and certificate reuse, drains, and joined cleanup.
- Native resource qualification passed with 96 visitors on one peer and two
  pooled relay connections in each transport (11.11s). Idle full-topology heap
  deltas were 31.67 MB QUIC and 28.75 MB WSS. Bare peer measurements passed native
  and JS/WASM (about 1.55/1.58 MB idle and 20.08/19.73 MB buffered); both outer
  transport measurements passed. These are observations, not new runtime limits.
- All four retained carrier-switch compositions passed with the race detector
  (21.13s). Lost-reply variants now live beside the connector owner, with both
  transports, the sole repaired path, exact ownership, one target transcript,
  and worker joins. Initial rebinding, long-clock, and revocation matrices remain.
- Python checks passed formatting, Ruff, mypy, and 392 tests (66.23s). Go lint,
  JavaScript lint, workflow actionlint/zizmor, and scoped companion lint passed.
  Shared website sources were regenerated from this exact native worktree;
  this also brings its stale additive target-security contracts up to the merged baseline.
- Full routine Go checks found one ordinary-forwarding fixture cleanup failure;
  a 100-repetition race reproduction is running. Other routine packages passed.
  Full JavaScript rerun passed 1,394 tests but one unchanged audience simulation
  exceeded its wall-clock budget during concurrent compilation; isolated checks
  passed without changing the test deadline.
- All seven ingress NAT cases passed in 7m30.652s, including verified UDP preflight,
  both policies, direct-only traffic, mapping changes, relay blackholes/recovery,
  both UDP-blocked WSS protocols, PostgreSQL state, revocation, and joined cleanup.
  Evidence is under `bench-results/ingress-nat`; all 44 connector cases are retained.
- Keepalive qualification passed (37.44s): real browser hosting, two-direction
  diagnostics, verified peer copy, readiness before advertisement, certificate
  transfer, donor drain, suspended-header/body fallback, and resumed hosts.
- Native publisher factory checks passed in Node/Bun/Python (10.96s); the real
  relay-traffic suite passed (52.34s) with raw headers and eventual bidirectional
  peer/hop measurements. No SDK-specific renamed inventory remains.
- T9's relay outer fault matrix now keeps its wire identity/half-close/join proofs
  while accounting/cleanup assertions live at their lower owners. Publisher drain
  cases remain: they prove write failure before session notification, not merely
  a duplicate inner-session close classification.
- The ordinary acknowledgment test passed 100 unchanged race repetitions (3.073s),
  so that alone did not reproduce its full-run cleanup race. Its fixture now
  completes both half-closes and waits for relay release before ending; strict
  server-error reporting and the exact once-only payload assertion remain.
- The strengthened acknowledgment fixture passed 100 race/shuffled repetitions
  (3.183s). The complete routine Go suite and public API example then passed.
- Final JavaScript routine run passed all 1,395 tests (four intentional skips,
  31.52s), without extending the audience simulation deadline. All companion
  workspace typechecks passed after regenerating and building its shared contracts.
- Full remaining owner race suites passed: relay 3.025s, tunnel 7.727s, peer
  53.566s, HTTP diagnostics 7.236s, and handwritten protocol 1.609s.
- The unchanged 44-case connector NAT inventory is now running through its
  existing Task. Clean-checkout native/portable artifact reuse and final generated
  parity will run after the consolidation commit; PRs remain drafts.
- A pre-commit size snapshot (including untracked helper/test files) is 197 files,
  +7,874/-3,076 lines since the audit implementation base. This includes new NAT,
  conformance, and lifecycle assertions, not just extractions; no net line-count
  reduction is claimed.

### 2026-12-10 — committed qualification

- Native consolidation `4cf331e1d` and companion `ae6686f6` are committed and
  pushed to the existing drafts. Both PR descriptions now describe the current
  runtime owners, compatibility, approved header changes, and pending checks.
- Ordered `task generate-check`, native `task format-check`, companion formatting,
  and exact-worktree `pnpm sync:shared:check` passed. Both worktrees were clean.
- B3: `task ci:sdk:build` and `task ci:sdk:restore` prepared and verified separate
  shipped and `tnlwasmtest` fixture artifacts from clean commit `4cf331e1d`.
  `publisher-wasm:run` then passed in 173.92s using both the verified fixture
  directory and restored race-enabled daemon test group. Chrome/workerd retained
  the original response through relay A loss, repair, and relay B loss, and
  preserved cancellation, durable restart, certificate reuse, drains, and joins.
- B5: `task ci:tests:build GROUP=state-load` followed by the database-load Task
  passed `TestLoadIngressServiceSnapshots` through the checked non-race binary
  (4.84s, 32 services, 20 complete snapshots across two control pools). This is
  build-reuse evidence, not a new throughput claim. Workflow tests now check both
  database consumers and preserve standalone defaults, selection, tier, deadline,
  shard, and explicit execution inputs; 18 focused build tests passed.
- B5's runtime campaign review retains container builds: they compile inside the
  pinned Linux image, share Go caches, and produce Pebble, dnsdev, and optionally
  an instrumented CLI. Host daemon artifacts are not equivalent to that inventory
  or its instrumentation. No cross-workflow cache or second build engine was added.
  Ingress defaults continue through the shared traffic-limit owner, config
  resolver/generator, and explicit daemon settings; no workload override was added.
- Final TypeScript typechecks passed after the build-workflow assertions changed;
  scoped lint passed. Current full branch size before these final evidence edits
  is 376 files, +24,659/-2,765 lines against the fetched `origin/main`.
- CI on `4cf331e1d` passed all four native build groups, the SDK producer, Go
  checks, service race suite, fuzzing, container, and initial client consumers.
  Its relay-kill job failed in steady traffic, before fault injection: 1,550
  successful requests, no request failures, but 50 missed offers. All 12,800
  fault-phase requests and all 1,600 shutdown requests succeeded without missed
  offers; all eight held streams survived and recovery was verified.
- The 50 missed offers split equally across visitor sources 2 and 4. Requests
  for service 0 stalled for about four seconds behind ingress B's peer opening;
  the ingress, publisher, relay, and visitor cgroups had no CPU throttling or
  memory-pressure events in that interval. This is not yet diagnosed. The same
  160-request/second Task is running locally without relaxing load or assertions.
  CI evidence is saved outside the repo as `relay-kill-48719252062`.
- The unchanged local relay-kill replay passed in 134.89s, including complete
  steady, fault, and shutdown offers, original held streams, and zero final
  sessions/connections/reservations. It did not reproduce Q8 and does not explain
  or supersede the failed CI evidence.
- The complete JavaScript suite passed after the final workflow assertions:
  1,397 tests, four intentional skips, 31.55s. Typechecks and scoped lint also
  passed; contributor instructions now show separate native load and portable
  fixture reuse without changing the normal compile path.
- Build-reuse evidence and checks are committed locally as `b110bc48e`; this
  follow-up has not been pushed while the existing CI diagnostics complete.
- CI integration on `4cf331e1d` completed all four unchanged connector NAT shards
  and both new ingress NAT shards successfully. Two runtime shards failed:
  `controls=2/tcp` sibling preparation had one reset in 300 visitor requests, and
  direct-only both-relay recovery passed traffic but returned a publisher-watch
  timeout at cleanup. All other integration jobs passed.
- Q10's fixture used the ordinary ten-second HTTP client for the native publisher's
  twenty-second watch (client call budget: 25 seconds). The sibling-preparation
  fixture already avoided that mismatch. Both now use one fixture constructor
  with native per-call deadlines; strict cleanup error checks remain unchanged.
- Q9's error was printed only after collecting all phases, without its start
  timestamp. Failed visitor diagnostics now include that timestamp to distinguish
  held preparation from deliberate replacement/retirement. All four sibling
  compositions and both direct-outage endings passed three race/shuffled
  repetitions. Q9 still lacks a reproduced cause; Q10 awaits CI confirmation.
- The complete unchanged connector NAT Task passed all 44 cases locally in
  31m3.301s, including traversal, mapping/conntrack/idle continuity, UDP-blocked WSS,
  PostgreSQL, and both quality policies. Together with CI's six successful NAT
  shards, this completes the preserved connector and new ingress NAT inventories.
- Q8's unchanged CI replay failed again, now in the fault phase: 12,792 successful
  requests, no request failures, eight missed offers, and all eight held streams
  surviving. Steady and shutdown each passed 1,600/1,600. Service 0 stalled about
  3.5 seconds, roughly 20 seconds after relay restoration; neither replay explains
  the cause. Original and replay evidence are retained separately.
- Shared admission diagnostics now separate gate, relay-reservation, and inner
  stream-opening time without changing deadlines, retries, or forwarding results.
  Synthetic-clock phase checks passed five race/shuffled runs; complete ingress
  (18.750s) and daemon (22.404s) race suites and repository formatting passed.
- Pushed `b110bc48e` and `89d84a423` to the existing native draft and refreshed both
  PR descriptions with the six CI NAT successes and all three runtime blockers.
  Final Go lint passed. New CI runs are Load `48722866462`, Integration
  `48722866383`, and Checks `48722866368`; completion watchers are attached.
- The timed local relay-kill campaign passed in 133.01s: complete 160-request/second
  offers in every phase, no request failures or missed offers, original held
  streams surviving, and zero final sessions/connections/reservations. Its logs
  contain the new gate/reservation/inner-opening fields. Q8 remains open because
  this still does not reproduce or explain CI's stalls.
- Five additional race/shuffled repetitions of the exact `controls=2/tcp`
  sibling-preparation case passed: 3,763 offered and completed requests, no
  failures/cancellations/retries, and zero final open runs or reserved assignments
  in every repetition. Preparation stayed held for 25–29 seconds across real
  watches and renewals. This narrows reproduction evidence but does not close Q9.
- CI Load `48722866462` on `89d84a423` passed every scheduled job: relay-kill,
  smoke, UDP fallback, connector traffic, both database shards, and transaction
  pooling. The extended opt-in workload was skipped as intended. Original and
  replay failures remain evidence for Q8; successful qualification is not its cause.
- That CI relay-kill campaign completed in 134.10s: 1,600 steady, 12,800 fault,
  and 1,600 shutdown requests, with no failures or missed offers. All eight held
  streams survived; first body after relay exit took 1.267s and verified recovery
  took 34.169s. Sampled admission diagnostics show at most 5ms gate, 18ms
  reservation, and 57ms inner opening; these are sampled values, not tail bounds.
- CI Checks `48722866368` passed Linux/macOS Go, both race groups, JavaScript,
  Python, workflow lint, container, framework-version, and macOS keychain jobs.
  The explicit Route 53/ACME staging job remained skipped. The current native
  PR has 97 successful checks, two intended skips, and three integration jobs
  still running; no current failures. This is a snapshot, not final qualification.
- Native `89d84a423` changes 370 files, +24,745/-2,300 lines, against the current
  `origin/main` merge base (`git diff --shortstat origin/main...HEAD`). The earlier
  376-file snapshot used a direct tip-to-tip comparison; these are different
  comparisons, not evidence of a six-file reduction. The companion worktree is clean.
- Q10 passed CI's exact direct-continuity test and strict publisher cleanup:
  `direct` 12.22s and `revoked` 9.71s, in successful runtime shard 10/16
  (`149774684106`). Native control-call deadlines are now qualified locally and
  in CI. Runtime shard 5/16 (`149774684000`) also passed all four sibling
  compositions, including `controls=2/tcp` in 75.69s. That pass still does not
  establish a cause for Q9's earlier reset.
- CI Integration `48722866383` completed all 72 jobs successfully. Across the
  native PR, all 101 checks passed with two intended skips and nothing pending
  on `89d84a423`. This includes both complete NAT inventories, public/portable
  consumers, state/runtime shards, CLI boundaries, and reusable build consumers.
- With passing logs/artifacts retained, requested one targeted diagnostic replay
  of relay-kill and runtime shard 5/16 on the same commit. These are unchanged
  diagnostic repetitions for Q8/Q9, not fixes or replacements for prior failures;
  the remaining workloads are not being repeated.
- GitHub's integration replay watcher twice stopped on HTTP 502 while fetching
  jobs. This is a monitor failure, not a workload result; checking the replay's
  explicit run attempt before reconnecting its watcher.

### 2026-12-11 — bounded test overlap pass

- Compatibility now shares the real admission transport and one ordinary traffic
  transcript. Explicit publisher rejection, missing shared state, and all three
  released-participant combinations retain their selectors. Each checks exact
  source/authority, PROXY metadata, initial/later bytes, both half-closes, final
  bytes, relay release, and authenticated-session reuse. Scripted relay rejection
  remains in `TestSharedPeerSetupFallbackRequiresEveryAttemptUnsupported`; its
  mixed-attempt matrix still fences substantive and physical-cleanup failures.
- Publisher fixtures share immediate signed carrier activation and the blocked
  physical-close constructor. Custom held activation and failed-setup callbacks
  remain explicit. Ordinary/paired retirement, failed acceptance, introduction,
  unpaired/late halves, distinct-peer exhaustion, joined reuse, and sibling
  progress keep every existing assertion and test case.
- Repair headers now use one slot-explicit fixture constructor instead of
  repeating the selected/surviving-relay transcript. The scripted transport stays
  local: its physical-close injection and virtual-time command scheduling are
  different from visitor-setup deadline/reset instrumentation.
- Reviewed diagnostic conformance against projection and middleware tests. Keep
  the independent exact encoder matrix: a shared encode/decode roundtrip alone
  can accept a matching bug. Wire RTT bounds, tolerant HTTP/JSON values, all 256
  slots, freshness equality, request freezing, spoof removal, browser aging, and
  historical persistence remain distinct boundaries, not duplicate matrices.
- Daemon continuity already shares the verified-TLS upgrade target and PostgreSQL
  probe. Keep all compositions: their fault, authority, and target-socket evidence
  differs. No daemon fixture or application proof was deleted. The SDK/harness
  review likewise retains runtime-specific workflows, separate portable/native
  artifacts, Linux campaign instrumentation, 44 connector and seven ingress NAT
  cases, and their existing Task tiers and selectors.
- This pass changes nine test files by +135/-242 (107 fewer lines), measured
  against `89d84a423`, excluding this execution record. It removes repeated setup,
  not test cases; no qualification expansion or production changes are included.
- Before the additional fixture reductions, affected compatibility, repair,
  publisher, and HTTP diagnostic tests passed three race/shuffled repetitions
  (ingress 2.668s, publisher service 11.006s, HTTP 1.540s). Go lint passed after
  the reductions. Ten final race/shuffled repetitions passed (ingress 4.848s,
  publisher service 28.807s). Complete race/shuffled owner suites passed: ingress
  18.797s, publisher service 166.298s, HTTP 7.384s. No test selectors or tiers changed.
- Recovered the actual diagnostic replays on `89d84a423`: integration attempt 2
  passed; relay-kill attempt 2 failed steady traffic with 1,481 successes, two
  failures, and 117 missed offers. Fault traffic passed 12,800/12,800 and shutdown
  passed 1,600/1,600; final resources were zero. One admission spent 0ms at the
  gate, 19ms reserving, and 4,328ms in inner-stream setup. Q8 remains open; that
  last measurement includes stream creation, introductions, and acceptance.

### 2026-12-11 — queue diagnosis and connector comparison

- An instrumented local relay-kill run failed fault traffic: 12,396/12,428
  successful requests, 32 failures, and 372 missed offers. Steady and shutdown
  phases passed. Slow openings spent microseconds creating and introducing
  streams, then up to 3.134s waiting for acceptance. Some selected direct UDP;
  publisher frame queues also dropped packets. This does not establish the cause
  of CI's steady WSS stall. The subsequent all-path diagnostic run passed; its
  pass does not replace the failure.
- Removed temporary packet snapshots and `*_debug` logs. Admission diagnostics
  now separate stream creation, introduction writes, and acceptance reads from
  the existing total, which also includes cancellation joins and failed cleanup.
  Virtual-time tests attribute independent delays to each operation.
- Added a deterministic queue-boundary regression: with one remaining queue
  slot, a two-fragment encrypted packet was partly enqueued, partly dropped,
  and reported as successfully written. It failed before the change with one
  queue drop. The candidate waits for space for the complete packet without
  increasing the queue; deadlines, cancellation, alternate selection, and
  suspension interrupt the wait. Twenty focused race/shuffled repetitions passed.
- The first full affected race run passed ingress (21.140s) and connector stream
  (164.716s), but exposed the direct bounded-queue fixture's old assumption that
  every application write drops rather than waits. Its 1,000-frame queue-pressure
  injection now uses the same frame boundary as the unread-TCP test; it retains
  queue-limit/drop, sibling-progress, replacement, fencing, and physical-join
  assertions. The focused packet/direct/TCP selection passed 20 repetitions.
- CI on `dad079d7a` finished with 98 successes, three failures (including the
  integration aggregate), and two intended skips. Runtime shard 5/16 reproduced
  a shared request reset in `controls=2/http`: request start
  `2026-12-11T06:40:54.534605174Z`, duration 1.050028138s. All four compositions
  remain. Shard 10/16 also failed revoked-publisher cleanup with
  `stream is not bound to the current claimed connection`, and
  `TestIntegrationPublisherFallsBackAfterQUICConnectionFails` with
  `publisher shutdown: context deadline exceeded`. Reopened Q10; Q9 and Q11
  remain unexplained. These are not qualified by passing repetitions.
- The newer Q9 log narrows the opening failure: peer
  `ipp_WJkIl2hla2KXRYaYcsonLx` lost both bootstrap carriers after 28/29ms at
  `06:40:54.599Z`/`06:40:54.643Z`, before the failed request received application
  bytes. Its two attempts reported admission denial, not stream creation delay.
  A later peer for the same run and publisher connection IDs served successfully.
  The existing log does not identify which bootstrap fence rejected the first
  peer; preserve those fences and diagnose the rejection before adding retries.
- Pinned the performance baseline to merge base
  `9ead0c0876f7a2b9248c7a8047cce1b736dbc76a` in a separate worktree. Both
  checkouts use byte-identical `TestLoadConnectorUDP` and Task commands. Baseline
  production code is unchanged; its test-only publisher client receives the
  candidate fixture's uncapped HTTP transport so native operation deadlines,
  rather than a ten-second fixture cap, bound twenty-second watches.
- The opt-in workload uses real connector/publisher/ICE/authentication/QUIC and
  target sockets, both policies, 256-byte/64-KiB echo exchanges, and one/16
  retained connections. Relay packets are blackholed during UDP windows; warmup
  finishes before timing. Fallback/recovery checks exact bytes, original target
  sockets, pair/run identity, and direct packets after recovery. CPU and
  allocations cover the entire in-process topology; PostgreSQL/kernel memory
  are excluded. Sampling buffers remain alive across heap snapshots.
- Early one-second smoke checks passed both checkouts. The initial five-second
  baseline run predates the warmup/sampling corrections and is not used as the
  final comparison. The revised candidate run passed; the next baseline attempt
  failed compilation in its fixture-only overlay before running any workload.
  Corrected that overlay using the actual fixture fields and client signature;
  all raw attempts remain in the private comparison logs. Repeated sequential
  comparisons are still pending; no no-regression claim is established.
- The sequential campaign completed three baseline runs and four candidate runs
  with five-second windows, Go 1.27.5, darwin/arm64, and GOMAXPROCS=14. All
  application/recovery/ownership assertions passed, but performance regressed.
  For 64-KiB exchanges, medians across runs were:

  | policy        | connections | baseline/candidate duplex Mbit/s | baseline/candidate p99 | CPU per exchange change |
  | ------------- | ----------: | -------------------------------: | ---------------------: | ----------------------: |
  | auto          |           1 |                    231.8 / 194.7 |        8.04 / 21.07 ms |                   +1.7% |
  | auto          |          16 |                    317.6 / 307.5 |      73.98 / 147.29 ms |                   +3.5% |
  | prefer-direct |           1 |                    242.8 / 231.6 |         5.32 / 5.61 ms |                   +4.9% |
  | prefer-direct |          16 |                    328.2 / 290.3 |    73.17 / 1,044.38 ms |                   +4.1% |

  The candidate's 16-connection runs included p99 values near two seconds;
  baseline p99 values stayed below 77ms. Small-payload medians were much closer,
  with overlapping run ranges; those do not excuse the large-payload regression.
  Raw logs, workload, baseline fixture overlay, candidate production patch, and
  their SHA-256 manifest are retained in
  `bench-results/connector-udp-compare-20261211`. The tested candidate patch hash
  is `f34c69b4619e532d94b83c506dba1efdf6aba3f111aa6497055b89893f182c33`.
  Q12 remains open.

- Created a separate `dad079d7a` worktree with only the identical workload/Task
  overlay to separate the queue candidate from the rest of the PR. Three
  unmodified-PR measurements passed sequentially, without concurrent checks.
  Their 64-KiB median goodput was 239.2/326.6 Mbit/s for auto at one/16
  connections and 241.6/326.3 Mbit/s for prefer-direct. All six 16-connection
  p99 values stayed between 71.50ms and 74.21ms. The seconds-long tail appears
  with the proposed blocking queue change, not the unmodified PR.
- Rejected the blocking queue proposal. Packet delivery is deliberately bounded
  and nonblocking; waiting locally changed inner QUIC's recovery behavior and
  failed the performance requirement. The narrower candidate drops the complete
  encrypted packet when both fragments do not fit, retaining the original
  inner-QUIC recovery semantics. The queue-boundary test now checks full-drop
  and full-admission cases, rather than prescribing backpressure. Restored the
  original 1,000-application-write direct fixture unchanged. Removed the unused
  private `flush` method and its sole self-test; it had no production callers,
  so its marker branch, channels, and failed-sender wakeup are no longer live
  behavior. The narrower queue regression fails on `dad079d7a` when one slot
  remains, and the full peer race/shuffled suite passes (54.385s). A fresh
  three-baseline/three-candidate sequential comparison is running.
- The six-run nonblocking campaign completed successfully. Across all eight
  cells, median goodput differed by less than 0.5%; 64-KiB/16-connection p99
  returned to 72–75ms. Median CPU per exchange changed by -0.8% to +1.2%, and
  allocation counts per exchange stayed within 0.25%. This is not final
  qualification: one candidate's small-payload auto cell lost 25% goodput;
  auto direct recovery had a 757ms median against 702ms, including a 1.61s
  candidate attempt. Preserve these results and diagnose rather than excluding
  them. Raw logs and the exact nonblocking production patch remain beside the
  prior failed proposal.
- Split the follow-up work into the requested three native PRs: #214 is direct
  UDP from ingress to publisher; #220 contains benchmark additions, plain-TCP
  controls, independent upload/download/full-duplex measurements, profiles, and
  target-health-probe handling; #222 contains only the small packet-authentication
  allocation change. #222 remains draft and unqualified by repeated comparisons
  or old-connector backtesting. Neither follow-up changes #214's serving code.
  The earlier uncommitted benchmark overlay now lives in #220, not this branch.
- Registered all three PRs with `gh stack` as GitHub stack #223, then rebased
  the full stack onto `origin/main` at `8dc2036cf`. Resolved the connector import
  conflict without restoring Ed25519 and retained both joined-local-shutdown
  handling and raw independent yamux cleanup failures. The main checkout was
  untouched. Saved work was restored from stash
  `29bfe15e95e14bb8224ce325687fbb4397e1dc54`, which remains as a recovery copy.
  All four affected packages compiled. The first muxsession race run exposed
  the merge-only cleanup assertion from `8df9af6a4` being omitted by the linear
  rebase; restored that exact original resolution. Its matching production
  resolution was retained during the conflict. Protocol race tests passed.
  Subsequent qualification remains pending.
- Restored the merge-only assertion in `b2b788b0d`; the complete muxsession
  race/shuffled suite then passed three repetitions (13.488s). Cascaded that
  commit through #220 and #222 with `gh stack rebase --no-trunk --upstack`
  and pushed all three layers with `gh stack push`. All remain drafts.
- Carrier activation failures now retain their exact rejection category in
  private causes: routing lookup, lifetime/revision, run/ingress, endpoint/policy,
  shortened authority or routing deadline, and connected relay. No fence,
  deadline, attempt, or forwarding result changed. The expanded fence and held
  activation tests passed five race/shuffled repetitions (1.760s). A targeted
  rebased runtime run covers the complete sibling matrix, direct/revoked outage,
  and QUIC-to-WSS continuation; its result is pending.
- Rechecked Q11's actual `dad079d7a` shard-10 log: the final failing line is
  standalone cleanup with `tunnel: session cleanup failed: stream 4 canceled
  by remote with error code 1`, after the retained response and new visitor
  succeeded. The earlier shutdown-deadline report is not the complete failure
  inventory. Preserve both observations; no common cause is established.
- The rebased targeted runtime replay passed all four sibling-preparation cases
  (60.07–82.27s), both direct-outage endings (11.94s/8.47s), and QUIC-to-WSS
  continuation (24.75s), including strict cleanup. This local worktree still had
  the nonblocking queue candidate during that run; it is not exact-HEAD evidence.
  No activation-fence rejection reproduced, so Q8–Q11 remain open.
- Parked the unproven whole-packet queue proposal, regression, and unused-flush
  removal in named stash `095617c3e277a62c57593ddb6076237440cbee61`. The feature
  worktree now has no queue-tuning changes. Benchmark and authentication work
  stay in their separate PRs; qualification must not depend on those changes.
- With that queue proposal parked, full ingress and daemon race/shuffled suites
  passed (18.688s/22.411s), and complete Go lint passed. Its first attempt found
  the archived benchmark `_test.go` under ignored `bench-results`; renamed the
  archive to `.go.txt` without changing its bytes so Go no longer discovers it
  as a separate package. This was an evidence-layout failure, not serving code.
- CI at `b2b788b0d` failed its race-enabled runtime smoke before steady load:
  visitor-1's first `/hold` request returned EOF. Both bootstrap carriers for
  peer `ipp_xwTSF9raKLbddxGpc2H98O` closed after 29ms/18ms, and its two ingress
  attempts failed without forwarding a visitor byte. Raw job log and all 27
  workload artifacts are retained under the private temporary directory.
- The exact race-enabled Linux smoke replay at `1a21fd276` passed with no queue
  proposal or authentication optimization. This does not explain the CI failure.
  The first diagnostic commit kept fence categories only in private causes;
  safe operator reporting deliberately does not format those strings. Added a
  typed category accessor and `peer_carrier_rejection` fields per relay attempt,
  preserving private causes and every admission check. Focused fence and
  operational-report race/shuffled tests passed five repetitions.
- Q10's retained shard-10 failure contains the invalid-stream sentinel joined
  with control's exact 404. The publication loop added that sentinel
  unconditionally when `ServeConnectorPeers` returned; worker failures were not
  being suppressed by visitor classification. A new deterministic lifecycle
  test reproduced the same invented error, both with and without an independent
  cleanup failure. Preserve a worker's actual error unchanged; use the sentinel
  only when it exits unexpectedly without an error. The regression and affected
  cancellation/revocation tests passed ten race/shuffled repetitions (29.365s).
  Physical relay joins and exact-run close checks remain asserted. Q10 remains
  open pending repeated integration and CI; its fixture assertion is unchanged.
- At `f0f1a0c89`, the exact Linux relay-kill replay passed 1,600/1,600 steady,
  12,800/12,800 fault, and 1,600/1,600 shutdown requests with zero failures or
  missed offers. All eight held streams survived. Full muxsession, peer,
  publisher/service, ingress, daemon, and tunnel protocol race/shuffled suites
  passed, as did formatting, generation, and complete Go lint. Three repeated
  runtime compositions passed all sibling cases, both direct-outage endings,
  and retained QUIC-to-WSS continuation with their strict cleanup checks.
- CI at `f0f1a0c89` reproduced early smoke failure on two initial held requests.
  The new diagnostic records `routing_lifetime_shortened` for both. Preserve
  its job log and workload artifacts separately from the passing local replay.
  Refreshed conservative local clock estimates can shorten routing and relay
  deadlines while bootstrap is in flight, without changing the signed grant.
- Bootstrap offered the entire routing and relay lifetimes despite its shorter
  existing setup deadline. Bound both offered deadlines to that setup deadline;
  do not alter the signed authority, extend any lifetime, add retries, or relax
  a fence. A deterministic regression first reproduced routing and relay
  estimate rejection, then passed with the bounded offer. Current routing or
  relay expiry before the offered deadline still rejects activation. The new
  regression, restoration, and unsupported-fallback suites passed ten
  race/shuffled repetitions (3.432s). CI and exact workload qualification of
  this correction remain pending; no earlier blocker is closed by this unit run.
- At `78a2d1729`, race-enabled Linux smoke passed 160/160 steady, 640/640
  relay-restart, and 160/160 shutdown requests, with zero failures or missed
  offers and all eight held streams surviving. Exact Linux relay-kill passed
  1,600/1,600 steady, 12,800/12,800 fault, and 1,600/1,600 shutdown requests
  under the unchanged 160-request/second workload; all eight held streams
  survived. All six owner race/shuffled suites, formatting, generation, and
  complete Go lint passed on this head.
- Two expanded runtime repetitions on `78a2d1729` passed all four sibling
  cases, direct/revoked outage endings, 96-visitor WSS relay repair, last-WSS
  carrier restoration, both-relay restart continuity, and same-stream
  QUIC-to-WSS continuation. Cleanup and target/replay assertions stayed strict.
  CI and the final pre-feature performance comparison remain pending.
- Prepared detached comparison worktrees at pre-feature `8dc2036cf` and feature
  `78a2d1729`. Both contain byte-identical benchmark sources and the same Task
  from #220; baseline adds only the native watch-client fixture correction.
  Both daemon packages compiled. No queue proposal or #222 authentication
  optimization is present. Six sequential, counterbalanced runs are pending:
  baseline/candidate/candidate/baseline/baseline/candidate, 5s echo windows,
  8 MiB per streaming direction and connection, `GOMAXPROCS=14`. Plain TCP,
  auto/prefer-direct, one/16 connections, upload/download/full-duplex, fallback,
  target ownership, hashes, half-closes, final bytes, and strict cleanup remain.
  Raw results, exact source hashes, tracked overlays, command, and statuses are
  retained in the private `ingress-peer-rebased-perf-78a2d1729` directory.
- The first comparison launcher failed before starting a measured process:
  Bun rejects `stderr: "stdout"`. Its zero-run manifest and raw launch failure
  remain retained. Corrected only output capture to a shared file descriptor;
  the unchanged six-run campaign uses a separate `-retry1` evidence directory.
- All 101 native CI checks passed on exact head
  `78a2d17291654c7c6714f56bbfe2d76570b51006`, with two intended skips. This
  includes all four runtime workloads and all six NAT shards. The checks JSON,
  workload artifacts, relay-kill log, and runtime shard 5/10 logs are retained.
  Repeating relay-kill and runtime shard 10 on the same head without a push;
  the performance campaign continues separately. Passing this run does not
  establish a cause for the earlier WSS admission stall or every cleanup failure.
- All six current-main/feature comparison runs completed successfully, including
  strict fallback, target ownership, bytes, hashes, half-close, final-byte, and
  shutdown checks. The 32 measurement cells per run are retained verbatim, with
  a checked summary of three baseline and three candidate samples per cell.
  Echo throughput median changes span -2.05% to +1.23%; connector streaming
  medians span -1.05% to +0.61%. Echo CPU/exchange changes span -0.70% to +1.22%,
  and allocations/exchange -0.69% to +0.22%. The 64-KiB/16-connection p99 medians
  were 73.89ms → 74.28ms (auto) and 72.52ms → 73.62ms (prefer-direct).
- Do not close Q12: the 256-byte/single-connection auto median was 28.660 →
  28.072 Mbps (-2.05%), with every candidate sample below the baseline range.
  Auto direct-recovery median was 702.4 → 753.7ms (+7.30%); candidate samples
  were 1101.9ms, 705.3ms, and 753.7ms. Prefer-direct recovery was 708.7 →
  704.7ms, with about 1.11s outliers on both sides. No cause for those gaps is
  established. Plain TCP controls still show the much higher absolute ceiling:
  roughly 15.6–47.5 Gbps for large echo versus 0.24–0.33 Gbps through connector
  UDP. Near-old throughput is not a claim that absolute performance is good.
- The runtime rerun watcher failed twice with GitHub HTTP 502, not a failing
  test. Direct job metadata confirms shard 10's rerun succeeded; shard 5 also
  succeeded in that attempt. Attempt-specific job listing shows the rerun
  included additional jobs, not only the requested shard. Preserve those
  observer failures and distinguish them from workload outcomes. An event
  listener now waits for the remaining suite completion.
- Same-head replay passed relay-kill and runtime shards 5/10. The latest check
  snapshot again has all 101 successes and two intended skips. Q10 is closed:
  its native watch deadline and actual worker-error propagation are corrected,
  with deterministic failure-before/pass-after evidence and unchanged strict
  integration cleanup. Q8, the original Q9 sibling-reset attribution, Q11, and
  Q12 remain open. The event subscription preview is unavailable for this
  account; its 403 is not an authentication failure or a test result.
- Native-only CI follow-up: #214 is green, #220 failed runtime shard 7 with
  a fixture race, and #222 failed portable connector shutdown in Chrome/workerd.
  The race is a `net.DefaultResolver` pointer replacement in the next direct
  fixture versus a DNS worker finishing after the preceding outage test.
  Keep one resolver for the test process and switch only an atomic, owned DNS
  target; retain the local DNS server until runtime cleanup joins. The updated
  lifetime regression failed before the fix and passed three times afterward.
  Complete daemon race/shuffled tests, exact shard 7, and static checks passed.
  No serving code, timeout, cleanup assertion, or test selector
  changed. The unmodified #222 Chrome/workerd replay also passed; its retained
  CI shutdown failure is not explained or suppressed by that pass.
- The owner requests all three native PRs green, then ready for review. Keep
  their existing performance caveats visible; do not merge or change deployment
  pins. The companion docs PR is outside this follow-up's scope.
- At `a37bd8bc5`, #214 passed all current-head CI. The restacked #220
  (`671a84362`) and #222 (`d4e1cefc9`) exposed further failures. First-attempt
  #222 relay-kill and #220 DNS jobs failed before tests on HTTP/2 errors from
  `proxy.golang.org` and `sum.golang.org`; checksum verification and workloads
  were unchanged. #222's same-head relay-kill retry then reached the test and
  failed one of 12,800 fault requests, with no missed offers. The visitor got
  3,251 of 32,768 response bytes; publisher and ingress diagnostics correlate
  `vc_p3nOcwTUXei4eZjxyvXkrz` with a one-second delivery-close deadline and
  a remote stream reset. Other requests on that same peer stalled for that
  second and recovered. #220's relay-kill run completed 12,760 fault requests
  with no request failures but missed 40 offers, following a roughly 3.4-second
  same-service TLS stall on one ingress. Neither stall is explained.
  All eight held streams survived both runs. Full logs and attempt-specific
  artifacts are retained under the session's approved temporary directory.
- The unchanged #222 Chrome/workerd target passed twice locally, including the
  restacked head. The exact `SCENARIO=relay-kill RPS=160` Linux workload also
  passed locally at `d4e1cefc9`: 12,800/12,800 fault requests, no failures or
  missed offers, and eight retained streams. These passes do not supersede
  the CI failures. Add bounded cumulative peer packet counters to publisher
  failure diagnostics to distinguish local queue drops, lost probes and path
  availability on the next observation; never log packets or keys.
- #220 state shard 16's expiry test waited on wall time while the operation's
  authorization clock starts from its supplied entry timestamp. Signing and
  scheduling before entry could therefore release the lock before expiry.
  An offset-clock case reproduced acceptance before the fixture correction.
  Spend the same signed credential budget after proving the row wait, on the
  operation's elapsed clock instead; retain the exact denial, rollback, sibling
  progress and zero-partial-write assertions. All four cases passed three times
  after the correction. No serving authorization or credential deadline changed.
- #222's Go race suite found five instead of six telemetry facts in the
  immutable-scope test. Its real SQLite collector is best-effort with a 500ms
  storage budget; the count failure does not identify which event was lost.
  Keep that budget and all six fact/copy/deduplication assertions, but use the
  existing telemetry tests' controlled-time pattern so runner scheduling cannot
  spend the storage budget. The complete telemetry race/shuffled suite passed
  ten repetitions. This does not claim a production telemetry-delivery guarantee.
- `1b564ace8` contains only the two clock-sensitive test corrections.
  Exact state shard 16 and final formatting, generation and Go lint passed.
  Packet-counter and read-only selection-sampling regressions passed ten times
  under the race detector and shuffled order. The diagnostic Linux relay-kill
  run also passed all 12,800 fault requests with no missed offers and retained
  all eight held streams. Some successful peers recorded local queue drops;
  that alone does not establish the CI stalls' cause. The first complete
  publisher race/shuffled invocation was terminated by its outer 300-second
  command budget; the same three repetitions are running with more outer
  command headroom and the unchanged five-minute Go test deadline.
- At `bab1327ac` / `c088b6752` / `11283cb38`, #222's relay-kill job
  failed again: 12,774 completed requests, one truncated response and 26 missed
  offers. The failed visitor `vc_rbykFfyKPyZIeJzcFWVLzb` received 29,888 of
  32,768 bytes. Its publisher selected direct delivery, reported all three
  paths healthy and no direct-path queue drops; relay counters are cumulative
  and do not attribute their earlier drops to this visitor. The root cause is
  still open. Preserve job `150027549217`, run `48797816977`, and artifact
  `16529103277`. A separate local diagnostic with the same 160-RPS workload,
  publisher CPU capped at one and ingress/relay CPU capped at half a core,
  passed. These tighter diagnostic limits are not qualification settings and
  changed no committed configuration.
- #214's macOS shard failed the held-activation routing-change test. Its
  synchronous fixture refresh can finish a healthy carrier renewal after the
  repair takes the activation gate, then wait for that gate before returning
  to the test that must release activation. Forcing that ordering reproduced
  both original assertions failing before correction. Run refresh under the
  fixture's joined worker owner, so the test can observe and release activation
  while renewal waits. Preserve the gate, complete reservations, exact captured
  authority, stale-state rejection, expiry and surviving-carrier assertions.
  Include the same forced ordering in both activation tests. Both tests passed
  1,000 repetitions after correction, the complete ingress race/shuffled suite
  passed three times, and formatting, generation and Go lint passed.
- The complete publisher command with three repetitions exceeded its five-minute
  whole-command deadline after 715 passing cases and no assertion failures.
  Three separate complete invocations retain that same five-minute deadline
  per invocation; all three passed in 193s, 197s and 201s. No test or repetition
  was removed. Latest-head peer/protocol race/shuffled suites passed three
  repetitions, and Chrome/workerd passed.
- At `e7bf1885d`, #214's relay-kill CI completed 12,780 fault requests with
  no request failures but missed 20 offers; maximum successful duration was
  3,829ms. Retain job `150037727516`, run `48800730201`, and artifact
  `16530920159`. This reproduces the load problem without #222's optimization.
  No runtime tuning or deadline change is justified by the evidence collected
  so far. #222 at `be01eeea1` also timed out its real Bun deployment publication
  test at the existing ten-second limit; the unchanged focused local replay
  passed. Neither passing local replay supersedes its corresponding CI failure.
- #220 at `f42af22f7` failed the deployment lease-loss cleanup test waiting for
  its first publication to start. The fixture seeds a forty-millisecond lease
  before asynchronously starting the runtime, so runner scheduling can consume
  that budget before the case under test begins. Use the test clock for this
  deterministic lifecycle case, retaining the forty-millisecond expiry,
  one-millisecond polling, exact assignment, independent cleanup failure,
  owner-stop deadline and joined-worker assertions. The case passed 100
  race/shuffled repetitions, the complete deployment suite passed three
  race/shuffled repetitions, and formatting, generation and Go lint passed.

### 2026-12-11 — receiver diagnostics

- #214 at `eed562162` failed relay-kill again: steady traffic had three
  failures and 78 missed offers; fault traffic had 65 failures and 702 missed
  offers; shutdown missed 180 offers. All eight held streams survived. Preserve
  run `48804596884`, job `150051429846`, and exact artifact `16534947424`.
  Many failed responses were partial. This is below #222's allocation change.
- #222 at `f004f2bdc` passed the complete JavaScript suite locally, with
  deadlines unchanged. Its binary CI then failed binding wildcard TCP 443 and
  `127.0.0.2:443`, while the preceding built-process cases passed. Preserve
  run `48804599248` and job `150056611788`. The conflicting socket owner is
  unknown; do not add waits, change ports, or blame daemon cleanup without
  establishing that owner.
- A separate diagnostic worktree at `0xcadams/ingress-peer-packet-trace` keeps
  an uncommitted trace overlay on `eed562162`. Its unchanged 160-RPS relay-kill
  replay passed all 12,800 fault requests with no missed offers and eight held
  streams, but recorded 403 drops in ingress's shared non-QUIC receive queues
  and none in ICE input queues. No trace events were dropped. The trace records
  only packet numbers, stream offsets, recovery metrics, and queue counts; it
  records no payloads, keys, credentials, tokens, or addresses. Preserve
  `native-peer-packet-trace-replay1`, `native-peer-packet-trace-overlay`, their
  source hashes, and `packet-trace-summary.json` in the external evidence
  directory. This perturbed diagnostic is not qualification and does not
  establish the cause of CI's stalls.
- Add fixed-size socket receive-drop counters and detached ingress peer
  snapshots to existing budgeted logs. The non-QUIC and ICE counters are
  socket-wide, not attributed to a visitor. A real UDP saturation test checks
  the non-QUIC counter; the existing ICE bound test checks its exact drop count
  and retention across replacement. No queue, scheduling, authority, workload,
  retry, or deadline changes are included.
- Receiver diagnostic regressions passed ten race/shuffled repetitions.
  Complete peer, ingress, and daemon suites passed three race/shuffled
  repetitions; selected publisher diagnostics and peer lifecycle cases also
  passed three. The complete publisher race/shuffled suite and real
  Chrome/workerd integration passed. Formatting, generation, and Go lint passed.
  The unchanged local Linux relay-kill workload also passed all 12,800 fault
  requests, with no missed offers and eight held streams. Existing budgeted
  ingress logs contain the new receive-drop counters. These passes do not
  explain or supersede the failed CI runs above.
- An attempted whole-package Node Go/WASM run failed native WSS-server and
  TCP-buffer fixtures with `host_options_unsupported` and unsupported socket
  operations. Keep `native-receiver-diagnostics-wasm.log`; do not call that
  run a pass or remove those assertions. Use the existing real portable SDK
  integration target for supported Chrome/workerd host paths.
- #220 at `2360706ff` failed workerd's `close-deployment` phase with
  `sdk.cleanup_failed`. The retained tree contains a connector stream cleanup
  marker, cancellation, and an additional untyped cleanup result; it contains
  no QUIC stream reset or deadline marker. Preserve run `48804599088`, job
  `150056973968`, and `native220-236-connector-wasm-ci.log`. The successful local
  Chrome/workerd replay does not establish the cause, and the cleanup assertion
  remains unchanged.
- #214 at `eed562162` also failed connector NAT shard 3/4's
  `continuity-conntrack` case after all 17 ordered messages crossed its original
  target connection. The publisher and probe passed; connector cleanup returned
  a deadline. Preserve run `48804596919`, job `150057037739`, exact artifact
  `16532444403`, and the `continuity-conntrack-1-f1d2a8` evidence directory.
  The focused local case at `ea7068c6e` passed with its assertions unchanged;
  no relationship to workerd's untyped cleanup result is established.
- A six-run counterbalanced comparison of benchmark head `ed7812cbe` against
  optimization head `110394d8c` passed all six planned runs. Their only source
  difference is `peer_packet.go`; benchmark source hashes match. The same
  five-second echo cells and eight-MiB streaming cells ran sequentially, with
  `GOMAXPROCS=14`, without competing local workloads. Median echo throughput
  rose 2.53–9.46%, CPU per exchange fell 3.05–12.15%, allocated bytes fell
  29.99–38.55%, and allocation counts fell 8.79–9.93%. Median auto streaming
  throughput rose 9.03–13.38%; prefer-direct rose 8.34–9.61%. Streaming CPU per
  MiB fell 10.53–13.24%, allocated bytes fell 38.34–40.09%, and allocation counts
  fell 7.92–9.54%. Preserve `native222-110394-counterbalanced/manifest.json`,
  all raw logs, `samples.json`, and `summary.json`; the checkout restored its
  original clean branch.
- Recovery does not establish no regression: auto fallback medians were
  2225.6 → 2230.9 ms, with a candidate range reaching 2803.4 ms; auto direct
  recovery medians were 706.5 → 706.1 ms, with a candidate range reaching
  1008.1 ms versus a baseline maximum of 756.7 ms. Prefer-direct medians were
  2222.3 → 2225.0 ms fallback and 713.5 → 708.4 ms recovery. Retain every
  outlier. This completes the repeated #220/#222 comparison, not Q12's
  pre-feature comparison or the old-connector backtest.
- #222 at `110394d8c` repeated the same wildcard TCP 443 and
  `127.0.0.2:443` bind failures. Preserve run `48808542385`, job
  `150069667248`, and `native222-110394-binary-ci.log`. Added failure-only,
  bounded socket-owner diagnostics that report numeric PIDs, fixed process
  labels, address classes and TCP states, never command lines, environment,
  addresses or paths. Every bind, failure and preflight is unchanged.
  The redaction/bounds regression passed 100 race/shuffled repetitions; Linux
  reserved-listener ownership passed ten shuffled repetitions in a digest-pinned,
  network-isolated container. The complete daemon owner suite passed three
  race/shuffled repetitions. Formatting, generation, and Go lint passed.
- #214 at `ea7068c6e` failed the real portable suite: Chrome's PostgreSQL
  phase reported cleanup deadlines and workerd's `close-open` phase reported
  `sdk.connection_unavailable`. Preserve run `48808539721`, job
  `150070812406`, and `native214-ea706-connector-wasm-ci.log`. These failures
  remain separate from the native TCP-port conflict and are not explained by
  the successful local Chrome/workerd run.
- #222 at `110394d8c` also failed workerd's `close-deployment` phase with
  cleanup deadlines. Preserve run `48808542385`, job `150069667900`, and
  `native222-110394-connector-wasm-ci.log`. The two-thread Chrome/workerd
  replay at `6403a5640` passed unchanged; this is not a demonstrated CI fix.
- #220 at `98d4a232b` failed relay-kill with five request failures and 169
  missed offers. Steady and shutdown had no failures or misses; all eight held
  streams survived. Preserve run `48812883586`, job `150080717805`, exact
  artifact `16536684112`, and `native220-98d4-relay-kill-evidence/ci-relay-kill`.
  The five samples spent 4.40–4.60 seconds in visitor TLS and returned partial
  bodies at their unchanged five-second request limit. Three exact correlated
  ingress visitors spent 4.36–4.56 seconds awaiting peer admission; their publisher
  HTTP requests then ran for 510–599 ms before caller cancellation. Their
  ingress snapshots selected relay B and reported 2705–2707 socket-wide
  non-QUIC receive drops, zero ICE drops, and zero peer output queue drops.
  These cumulative socket counters do not identify which packets were lost.
  The cause remains open; neither queues nor deadlines changed.
- Reproduced a narrower WASM cancellation bug after Fetch response headers:
  response-body `read()` and `cancel()` reject with the same private abort
  reason as the request, but the adapter retained that identity only while
  waiting for headers. The deterministic regression failed before the fix
  for both original and cloned reasons; local body close also manufactured a
  host failure from its own abort. Preserve `native-fetch-body-abort-before.log`.
  Carry the existing request context and private reason matcher through its
  response body. Reads retain the exact context cause; close joins and ignores
  only that request's own abort echo. Other requests' reasons, independent
  AbortErrors, and a failed close after an owned read abort remain failures.
- The response-body regressions passed 100 repetitions. Complete WASM owner
  suites passed in Node and Chrome, the focused optimized artifact passed in
  Chrome, and the real Chrome/workerd integration passed with strict cleanup.
  Formatting, generation, and Go lint passed. Preserve `native-fetch-body-abort-*`.
  This fixes the demonstrated body-abort provenance gap; it does not establish
  the cause of every retained portable failure or change native connector
  retirement, terminal acknowledgments, authority, or packet lifetimes.
- Current #220 `cd57fb44d` and #222 `190d624a8` both failed relay-kill
  without request failures or timeouts. #220 missed 62 steady, 545 fault,
  and 124 shutdown offers; #222 missed zero steady, 652 fault, and 164
  shutdown offers. All eight held streams survived in both runs. Preserve
  runs `48814848222`/`48814849304`, jobs `150087838470`/`150087829173`,
  and exact artifacts `16539285582`/`16538076718`. Raw logs and extracted
  evidence use `native220-cd57-relay-kill-*` and `native222-190d-relay-kill-*`.
- Receiver counter maxima reached 15226/14306 non-QUIC drops on #220's
  ingress A/B and 14838/17411 on #222's. Every observed ICE drop count was
  zero. Publisher socket maxima were four and 27 respectively. These are
  socket-wide cumulative counts, not per-request attribution. Relay-kill
  resource snapshots show essentially no ingress/publisher cgroup throttling;
  that does not measure host scheduling pressure. Preserve the allowlisted
  comparison in `native-c733-relay-kill-comparison.json`. No queue, worker,
  workload, deadline, or CPU limit was changed in response.
- #214 `c733fc668` passed all 101 checks with two intended skips. Its
  relay-kill workload passed 12800/12800 fault requests, with no missed offers
  in any phase and eight surviving held streams. Preserve run `48814847964`,
  job `150087826606`, artifact `16538361667`, and `native214-c733-checks.ndjson`.
  Its ingress A/B receive-drop maxima were still 4691/7588, with no observed
  ICE or publisher receive drops. A nonzero drop count alone does not explain
  a failure. #220 has identical serving sources; its additions define benchmark
  functions and flags, with no benchmark work started by the separated workload.
  The successful and failed snapshots both show essentially no ingress or
  publisher cgroup throttling. Do not substitute an unchanged rerun for a
  demonstrated native fix; all three PRs remain drafts.
- The completed upper-layer checks found more than the early relay-kill
  failures. #220 `cd57fb44d` failed Linux unit tests in
  `TestSDKPublisherRecoversThroughPrivatePipeAndReleasesSlotOnEOF`: EOF cleanup
  returned `close tcp4 ...: use of closed network connection`. Preserve run
  `48814848527`, job `150087894482`, and `native220-cd57-go-linux-ci.log`.
  #222 `190d624a8` failed portable qualification in run `48814849393`, job
  `150091963152`: Chrome's `close-open`/cleanup included an inner QUIC idle
  timeout, then workerd's HTTP service selection returned 403. Preserve
  `native222-190d-connector-wasm-ci.log`; this is not declared fixed by the
  earlier response-body abort change. The reporting failures are aggregates;
  three cancelled checks on each upper layer are not passes.
- Reproduced the local publisher's listener race independently of scheduling.
  Hold the real HTTP server's entered accept after the local owner closes its
  listener, then start HTTP shutdown before allowing `Serve` to leave its
  listener registry. The original code closes the physical listener twice and
  returns the same spurious error as CI. Preserve
  `native-local-listener-close-before.log`. Both paths now join one physical
  close and retain its first result; a real close failure, including one
  joined with cancellation or an initial `net.ErrClosed`, remains an error.
  The original registration fence, publication drain, deadline, and HTTP
  serving join remain in place.
- The listener regression passed 1000 race/shuffled repetitions. The original
  SDK recovery/EOF case passed 100 race/shuffled repetitions; both cases passed
  100 shuffled repetitions in the digest-pinned, network-isolated Linux
  container. The complete local publisher owner suite passed three
  race/shuffled repetitions. Formatting, generation, and Go lint passed.
  Preserve `native-local-listener-close-*`. This fixes the reproduced local
  listener lifecycle bug, not the public receive pressure or portable inner
  QUIC idle timeout.
- At the next heads, #214 `bc4633b50` failed relay-kill with 279 missed
  steady offers, 133 failed fault requests and 1706 missed fault offers, then
  208 missed shutdown offers; all eight held streams survived. Preserve run
  `48821545730`, job `150111445406`, exact artifact `16543707092`, and
  `native214-bc463-relay-kill-*`. #220 `5f8386d` and #222 `f60cdff` passed
  their relay-kill and portable connector checks. These different outcomes
  do not establish a native traffic fix.
- #220's container build failed before source compilation while downloading
  `golang.org/x/sys` and protobuf from the Go proxy: both HTTP/2 streams
  returned `INTERNAL_ERROR`. Preserve `native220-5f838-container-ci.log`,
  run `48821545771`, and job `150111462284`. Reran only that infrastructure
  failure with its evidence retained; no download policy or source changed.
- #222 `f60cdff` failed `TestYamuxLocalShutdownJoinsPhysicalClose/peer_close`
  in macOS shard 1/2. Preserve run `48821544274`, job `150111460630`, and
  `native222-f60cd-macos-ci.log`. The exact existing regression failed locally
  in the 1000-repeat race/shuffled run. A 10000-repeat failure-before run
  additionally recorded the raw stream and session causes: local shutdown
  versus closed pipe, and reader EOF versus writer closed pipe.
- Yamux records its writer's failure before its final close; another close
  can stamp streams with a different cause. Record the first exact read and
  write failures at the existing socket owner. Stream cleanup can match one
  whole result to its selected session cause, an exact owned I/O cause, or
  its explicit local shutdown marker, then must join the socket and workers.
  `Read`, `Err`, and `JoinedLocalClose` retain the peer failure; independent
  resets, timeouts, lookalike errors, joins, physical failures, and cleanup
  aborts remain failures. Preserve `native-yamux-peer-close-*`.
- The three focused yamux cases passed 10000 race/shuffled repetitions, including
  the added peer-loss plus independent physical-close failure case. The complete
  muxsession suite passed three race/shuffled repetitions; focused Linux checks
  passed 1000, and publisher service and real Chrome/workerd integration passed.
  The complete peer suite passed three. The combined connector/peer command hit
  its five-minute whole-suite limit while the active reconnect case had run for
  two seconds; that case passed three focused repetitions. Retain the timed-out
  command and check the complete connector suite in separate normal-budget runs.
  All three separate complete connector race/shuffled runs then passed within
  their unchanged five-minute budgets; retain `native-yamux-peer-close-consumers-single-*`.
- A controlled-time inner-peer regression now reproduces a healthy idle
  connector expiring while its signed packet-path probes still run. Those
  probes are outside QUIC and cannot keep its idle timer alive. Public ingress
  peers already request ten-second QUIC keepalives; connector peers omitted
  them. Apply that same default at the shared inner-session owner, preserving
  explicit periods, caller options, stream/byte limits, and idle deadlines.
  The paired regression requires real delivery loss to retain the same idle
  timeout and verifies healthy delivery on the original retained stream.
  Preserve `native-peer-idle-before.log` and `native-peer-idle-*`. This explains
  a concrete source of inner idle loss, not every earlier portable failure.
  The paired idle/loss cases and explicit-config checks passed 100
  race/shuffled repetitions and 100 Linux repetitions. The complete peer suite
  passed three race/shuffled repetitions; the complete connector and publisher
  service suites, real Chrome/workerd integration, formatting, generation, and
  Go lint passed.
- The isolated CPU-profile overlay at `bc4633b50` retained the exact 160-RPS
  workload, all 12800 fault requests, and eight held streams without failures
  or misses. Ingress CPU samples were about 0.31/0.32 cores over five seconds;
  packet dispatch accounted for about 12% of ingress A's sampled CPU. Profiling
  perturbs scheduling and this local pass is not qualification. Preserve
  `native214-bc463-load-profile*` and the uncommitted overlay in the detached
  `ingress-peer-load-profile` worktree. A separate four-CPU-affinity diagnostic
  keeps the workload and component quotas but measures host/cgroup CPU pressure.
  It also passed all requests and eight held streams with no missed offers;
  ingress cgroup CPU-pressure totals advanced about three seconds over the
  80-second fault window, while host CPU pressure advanced 13.574 seconds.
  This does not reproduce the failed CI stalls. A two-CPU-affinity diagnostic
  is separate from qualification and keeps the same offered workload.
  It also passed all 12800 fault requests without missed offers and retained
  eight held streams; its maximum successful fault duration was 1968.218ms.
  Ingress CPU-pressure totals advanced 14.319/14.496 seconds and host pressure
  40.943 seconds over that window. Host pressure alone is not sufficient to
  reproduce the CI failure.
- #220 `9c48bbab0` failed relay-kill again with 18 missed fault offers, no
  request failures or timeouts, and all eight held streams surviving. Steady
  and shutdown phases had no missed offers; the fault maximum successful
  duration was 2011.394ms. Preserve run `48827741360`, job `150133494259`,
  exact artifact `16546417041`, and `native220-9c48-relay-kill-*`.
- Add bounded numeric cgroup and host CPU-pressure totals to the existing
  runtime resource snapshots and five-second samples, alongside visible CPU
  count. Quota throttling cannot measure runnable work waiting for host CPU.
  Missing pressure files stay unknown rather than reporting zero, and host
  totals must never be summed across containers. Focused parser/attribution
  checks passed 100 race/shuffled repetitions and the full daemon suite
  passed three. Preserve `native-cpu-pressure-*`; this is diagnosis, not a
  serving, workload, capacity, queue, or deadline change.
  The exact local 160-RPS relay-kill workload passed with the idle fix and
  pressure snapshots: all 12800 fault requests, zero failures/misses, and
  eight held streams. Ingress reported 14 visible CPUs and about 0.119 seconds
  of cgroup pressure over the fault window; host pressure was about 1.016
  seconds. PostgreSQL observations also retained their own cgroup and host
  totals. Preserve `native-peer-idle-cpu-pressure-relay-kill*`. These local
  results do not explain or waive the failed CI run.
- Focus is now #214 only; leave #220/#222 and their branch heads unchanged.
  At `4e90e8891`, runtime shard 10 failed
  `TestIntegrationPublisherFallsBackAfterQUICConnectionFails` after original
  target/visitor delivery and the new visitor both succeeded. Standalone
  cleanup returned `tunnel: session cleanup failed: stream 4 canceled by remote
  with error code 1`. Preserve run `48830384615`, job `150147537096`, and
  `native214-4e90-runtime10-ci.log`. The earlier interrupted local ten-repeat
  command also recorded that exact cleanup twice; it is reproduction evidence,
  not an uninterrupted qualification run.
- Failed shared-peer candidates closed their outer stream directly, while
  installed carriers used the peer owner's existing retirement classification.
  A prior remote reset therefore poisoned eventual ingress shutdown only on
  the candidate path. Reuse one carrier-close operation before and after
  installation. Keep the actual bootstrap/activation failure, no-downgrade
  boundary, physical-close join, survivor, independent joined cleanup errors,
  local resets, idle failures, and transport-close failures.
  The gated regression failed before the change with the same remote-reset
  cleanup shape, then passed 1000 race/shuffled repetitions. Preserve
  `native214-candidate-cleanup-*`; uninterrupted current/baseline runtime
  comparisons and complete affected owner checks are separate.
  Afterward the complete ingress and peer race/shuffled suites passed three,
  the regression passed 100 Linux repetitions, and the unchanged real fallback
  composition passed ten uninterrupted repetitions. Formatting, generation,
  and Go lint passed. Keep the native continuity suite and fresh CI separate
  from this local result.
  The fresh detached `4e90e8891` baseline then failed the same cleanup in
  three of ten uninterrupted repetitions; every failure retained the exact
  remote stream-4/code-1 cause. Its original visitor bytes, final bytes,
  new visitor, target ownership, and recovery observation assertions were
  unchanged. Preserve `native214-candidate-cleanup-baseline-runtime.log`
  beside the fixed run and the baseline worktree.
- The isolated one-CPU-affinity diagnostic at `bc4633b50` reproduced the load
  failure family without lowering the offer: steady had one request failure
  and 511 missed offers; relay-kill had 281 failures and 3670 missed offers;
  shutdown missed 318 offers. All eight held streams survived. Preserve
  `native214-bc463-load-profile-one-cpu*` and
  `native214-ci-one-cpu-comparison.json`. Both this diagnostic and failed CI
  retained partial response bodies, multi-second peer acceptance waits, and
  non-QUIC receive drops with zero ICE queue drops. This deliberately constrained
  run is not qualification or proof of one CI cause; no qualification limit,
  queue, deadline, workload, authentication, or assertion changed.

### 2026-12-11 — shared UDP receive dispatch

- Retain the exact `d07912b0e` relay-kill CI failure and artifact `16578399265`:
  46 missed steady offers, 610 missed fault offers, and 61 missed shutdown offers.
  Every started request returned its full body; all eight held streams survived.
- A separate one-CPU-affinity packet trace reproduced the failure family with
  the original workload: 39 fault request failures and 879 missed fault offers.
  Socket queues dropped 29162 packets; publisher inner sessions recorded 16162
  lost packets and send windows as small as 2400 bytes. This constrained trace
  is diagnosis, not qualification or proof that every historical stall has one cause.
- The physical socket passed direct packets through quic-go's shared 32-packet
  non-QUIC queue before ICE's existing per-peer 64-packet admission queues.
  A controlled burst now reproduces 31 lost packets with room still available
  at the peer. All ten failure-before repetitions returned 33 of 64 packets.
- Dispatch non-QUIC input on the existing physical reader directly into the
  bounded ICE queues. Keep authentication, source checks, queue bounds, drops
  on peer exhaustion, sibling progress, transport identities, and joined close.
  Preserve QUIC batching, packet-buffer ownership, ancillary data, ECN, and GSO.
  No blocking queue, replay, authentication optimization, or workload change is included.
- The burst regression passed 1000 race/shuffled repetitions after synchronizing
  pion's discovery-reader startup. Retain the earlier interrupted startup-mutex
  stack dump and the OOB fake's capability panic; neither was a qualification pass.
- The same one-CPU diagnostic with inline dispatch had no request failures and
  no shared receive drops. It still missed 118 fault offers and recorded 1881
  publisher packet losses. Preserve both complete traces and their summaries;
  the remaining misses are not waived or presented as a pass.
- The unchanged local relay-kill Task then passed: 12800 fault requests, zero
  failures or missed offers in every phase, eight surviving held streams,
  maximum fault duration 259.166 ms, and final cleanup assertions. Keep
  `native214-inline-relay-kill` separate from the diagnostic traces and fresh CI.
- The unqualified reader-scope candidate remains preserved in stash
  `87e6fc5b12605645b966b6db8af1c22a606c7d7b`; it is not part of this change.
  #220, #222, public docs, deployments, and production image pins remain unchanged.

### 2026-12-11 — portable connector opening preparation

- On `861ad3b3d`, relay-kill CI passed all 16000 requests, including 12800
  during the fault, with zero missed offers, failures, or timeouts. All eight
  held streams survived. Both ingress processes reported zero visitors and
  backend streams at shutdown; both relays reported zero occupied visitor
  stream slots. Keep artifact `16587123860` beside the failed `16578399265`.
- The only failing job was connector-WASM and its integration aggregate.
  Chrome failed during carrier loss and cleanup; workerd timed out preparing
  PostgreSQL while four other services renewed. Keep run `48907334276`, job
  `150415704481`, and `native214-861ad3b3d-connector-wasm-ci.log`.
- In Chrome and Node, a host abort queued by the first ML-DSA proof could not
  run before all 64 openings were returned as ready. Each service prepares
  this pool on startup and on authority renewal. Yield to the JavaScript event
  loop between batches, then check the original context before continuing.
  Keep signing and verifying each distinct opening before publishing the pool.
- The cancellation and full-pool regressions passed in Node and optimized
  Chrome. Focused native race/shuffled tests passed. The reproduction proves
  host starvation during signing; it does not isolate every historical timeout.

### 2026-12-11 — coverage audit and packet bursts

- Restore the four separated connector cases that lose either the hello or
  activation reply over QUIC or WSS. The connector owner also loses both
  replies in one repair, but its fixture cannot check that the real relay,
  publisher, and control agree. Keep all eight daemon compositions.
- A native connector-only request must succeed on the first try. Check each
  status, body, certificate, and trusted header before waiting for missing
  measurements. A request error fails immediately.
- `d9a93a58a` passed connector-WASM in Chrome and workerd. Of 108 checks,
  103 passed, three skipped, and relay-kill and its aggregate failed. Preserve
  run `48910131274`, job `150423067070`, and artifact `16588793416`. All eight
  held streams survived and every started request completed. The workload
  missed 503 fault offers and 144 shutdown offers. Fault p95 was 1941.759 ms.
- The shared non-QUIC counter stayed at zero. Sampled ingress ICE drops
  reached 481. The earlier one-CPU inline trace also had per-session input
  drops: ingress A and B reported 1318 and 1564 at their last observed maxima.
  Zero shared drops did not mean zero packet loss.
- Holding one peer's authentication blocked an unrelated reader from draining
  64 admitted packets in all three reproductions. Protect input and its shared
  candidate count per ICE session. Removal fences readers under the same lock.
- In separate one-lane diagnostics, a 96-frame burst dropped 32 frames at ICE
  input and 31 at endpoint output in each of 100 runs, despite ready consumers.
  A single yield at half capacity still lost frames in 6 and 15 of 1000 runs.
  Yielding outside locks on admission at half and full capacity passed both
  diagnostics 1000 times. These scheduling observations are not guarantees.
  A stalled peer still drops new input at its original bound.
- The independent-reader, concurrent close, input accounting, dispatch, blocked
  TCP, and direct replacement tests passed 100 race/shuffled repetitions.
  Keep `native214-ice-*`, `native214-writer-burst-before.log`, and
  `native214-drain-*` with the unchanged CI workload evidence.

### 2026-12-11 — inbound UDP after a conntrack flush

- On `19a8068ab`, all eight carrier-switch cases passed in runtime shard 5/16.
  Node, Bun, and Python passed the native publisher test. Chrome and workerd
  each retained the PostgreSQL transaction through five carrier interruptions.
  Local race/shuffled suites passed for peer, ingress, relay, publisher service,
  and connector streams.
- Load run `48913127416` passed. Artifact `16590217189` has all 16,000 complete
  32 KiB responses, no missed offers, failures, or timeouts, eight surviving
  streams, and zero final visitor, stream, and reservation gauges. Fault p95 was
  54.160 ms and the maximum was 2622.489 ms. Sampled ingress ICE drops reached
  two. CPU pressure was also lower than on `d9a93a58a`.
- Connector NAT shard 3/4 failed `continuity-conntrack`. Keep run `48913127469`,
  job `150434344409`, and artifact `16590750357`. One target connection carried
  414 ordered messages, but direct UDP did not recover within 40 seconds.
  Router A showed a peer-to-router `[UNREPLIED]` entry occupying the original
  public port instead of a mapping back to the connector.
- The independent reflector reproduced the collision before native startup.
  After a flush it sent from a previously contacted port before the connector
  reopened that mapping. The next outbound probe received no reply. Keep
  `native214-inbound-first-before` and the router's conntrack dump.
- On the easy-strict routers, mapped replies still go through forwarding.
  Drop UDP addressed to the router itself before Linux confirms a local flow.
  The preflight requires one unmapped drop and the exact original mapping on
  the next probe. The application still runs its own flush, exchanges messages
  on the original socket, and proves direct traffic with both relays blocked.
- All three local `continuity-conntrack` runs passed preflight, both direct-only
  checks, and cleanup. Each target recorded one connection and 16 ordered
  messages. Harness race tests, lint, and formatting passed. On `19a8068ab`
  the failed shard stopped before `continuity-idle`, `hairpin`, and
  `quality-postgres-auto`. Check the complete inventory on the next run.

### 2026-12-11 — QUIC send reset during visitor retirement

- `56cd972ad` passed all 44 connector and seven ingress NAT scenarios, including
  the three previously unexecuted cases. Artifact `16589384574` shows the
  inbound-first probe and both direct-only exchanges on one target connection.
  Relay-kill artifact `16591070133` has all 16,000 complete responses, eight
  surviving streams, and zero final reservations. Fault p95 was 16.639 ms.
- Of 108 checks, 103 passed and three skipped. Runtime shard 9/16 and its
  aggregate failed. Keep integration run `48914920121`, job `150440625951`.
  The 96-visitor WSS repair test reported `close called for canceled stream 84`
  at publisher shutdown. The shared peer's inner streams use QUIC even when
  both publisher connections use WSS.
- A visitor reset can land between reading the send context and half-closing
  the stream. The resulting untyped error hid the exact reset. The native
  regression reproduced this in 25 of 25 race runs. Read the send cause only
  after a failed native close. A successful FIN stays successful; local and
  abnormal remote resets keep their typed cause. A normal peer stop succeeds.
  The regression and existing half-close and reset cases passed 100 shuffled
  race runs. The 96-visitor WSS integration case passed all three local runs
  with the race detector. Keep `native214-quic-stop-*` with the CI log.

### 2026-12-11 — publisher startup across assignment replacement

- `31a307bff` passed all nine ingress peer cases, including 96 WSS visitors,
  eight carrier-switch cases, all 51 NAT scenarios, and the native and portable
  SDK checks. Relay-kill artifact `16591557531` recorded all 16,000 complete
  responses and eight surviving streams. Fault p95 was 16.260 ms. One ingress
  ICE drop and publisher queue drops were still visible.
- Of 108 checks, 103 passed and three skipped. Runtime shard 2/16 and its
  aggregate failed. Keep integration run `48916813350`, job `150446790021`.
  In the standalone QUIC capacity case, the certificate was installed and the
  publisher asked control about the original pair at 17 seconds. Both slots
  disconnected and reconnected at 20 seconds. The next regular heartbeat was
  due after the 30-second startup deadline.
- The controlled-clock regression reproduced the missing observation in five
  of five runs. Track the exact assignment keys used for startup confirmation.
  Once both replacement connections and local prerequisites are ready, use
  the existing repair delay for one fresh control observation. A state-only
  update spends no new attempt. The regular heartbeat still takes precedence.
  The regression passed 100 shuffled race runs. All four local capacity cases
  passed with the race detector. Keep `native214-startup-repair-*`.

### implementation notes

- Shared visitor introductions now replace inherited trace metadata with the
  current visitor span. Added a same-peer proof for two distinct parents and
  an untraced visitor.
- Ingress admission reuses its existing cancellation-aware gate. Relay commands
  now use the same validated opening operation with separate operation scope and
  no retry on a replacement session; ordinary forwarding retains its retry.
- Control ingress and publisher policy readers use one service-scoped IP-policy
  projector. Added a real-state comparison covering IPv4, IPv6, and policy removal.
- Scripted repair accounting now counts only new IDs in overlapping batches.
- Pure repair fences now cover every authority/assignment mutation without
  creating QUIC sessions. Late endpoint change, unavailability, and accepted
  renewal still cross the real held-activation boundary. Batch sizing no longer
  starts a peer; run-scoped snapshots use only the endpoint they observe.
- Ingress uses the shared retained-capacity lifetime and clean-unsupported
  classifier, while retaining visitor lookup, cancellation, and callback joins.
- Publisher public/connector callers now collect detached samples for the shared
  observability projector. Integration review and pure-matrix retirement follow.
- Go and TypeScript consume 15 fixed-clock HTTP header cases. Inspection tests
  reopen the database and check all original v2 observations and timestamps.
- Ingress NAT cases cover default auto, both quality policies, mapping recovery,
  relay-path blackholes/recovery, UDP-blocked WSS HTTP, and WSS PostgreSQL.
  The existing 44 connector cases and four shards remain.

## open decisions and blockers

- Matrix reductions require their named replacement assertions before deletion.
- Routing reads retain `serving_until` and read-only snapshots; admission retains
  `lease_expires_at` and locks.
- Diagnostic wire validation, tolerant HTTP/JSON projection, live freshness, and
  historical storage retain their distinct contracts.
- Shared connection setup retains a process/run lifetime; individual visitor
  tracing and reports retain their exact visitor scope.
- Connector and ingress NAT qualification passed locally and in CI. Final
  qualification remains open for Q8–Q12: the load stall, sibling reset,
  revoked-publisher cleanup, fallback shutdown, and connector UDP comparison.
