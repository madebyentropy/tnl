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
- [x] M2: reduce 8-to-4 connection-switch compositions after repaired-only lost-reply proof.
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
- [ ] Q9: diagnose the two-control TCP sibling-preparation reset from CI.
- [x] Q10: qualify direct-publisher cleanup with native control-call deadlines.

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
  qualification remains open because Q8's diagnostic replay failed; Q9's passing
  repetitions have not yet explained the original reset.
