import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { parseDocument } from "yaml";
import * as z from "zod";

const stepSchema = z.object({
  name: z.string().optional(),
  uses: z.string().optional(),
  run: z.string().optional(),
  with: z.record(z.string(), z.unknown()).optional(),
});
const workflow = z
  .object({
    jobs: z.record(
      z.string(),
      z.object({
        needs: z.array(z.string()).optional(),
        steps: z.array(stepSchema),
        strategy: z
          .object({
            "fail-fast": z.boolean().optional(),
            matrix: z
              .object({
                group: z.array(z.string()).optional(),
                shard: z.array(z.string()).optional(),
                include: z
                  .array(
                    z.object({
                      kind: z.string().optional(),
                      suite: z.string(),
                      shard: z.string(),
                    }),
                  )
                  .optional(),
              })
              .passthrough(),
          })
          .optional(),
      }),
    ),
  })
  .parse(
    parseDocument(
      readFileSync(new URL("../../.github/workflows/integration.yml", import.meta.url), "utf8"),
    ).toJS() as unknown,
  );
const tasks = z
  .object({
    tasks: z.record(
      z.string(),
      z
        .object({
          cmds: z.array(z.union([z.string(), z.object({ task: z.string() }).passthrough()])),
        })
        .passthrough(),
    ),
  })
  .parse(
    parseDocument(
      readFileSync(new URL("../../tasks/integration.yml", import.meta.url), "utf8"),
    ).toJS() as unknown,
  ).tasks;

test("compiles four native groups and one complete SDK, not one build per shard", () => {
  expect(workflow.jobs["go-build"]?.strategy?.matrix.group).toEqual([
    "state",
    "daemon",
    "cli",
    "connector",
  ]);
  expect(workflow.jobs["sdk-build"]?.steps.some((step) => step.run === "task ci:sdk:build")).toBe(
    true,
  );
});

test("NAT shards reuse the checked daemon build and retain separate evidence", () => {
  const job = workflow.jobs["connector-nat"];
  expect(job?.needs).toEqual(["go-build"]);
  const cases = job?.strategy?.matrix.include;
  expect(cases?.filter((entry) => entry.kind === "connector")).toEqual(
    ["1/4", "2/4", "3/4", "4/4"].map((shard) => ({
      kind: "connector",
      suite: "connector-direct:nat",
      shard,
    })),
  );
  expect(cases?.filter((entry) => entry.kind === "ingress")).toEqual(
    ["1/2", "2/2"].map((shard) => ({ kind: "ingress", suite: "ingress-peer:nat", shard })),
  );
  expect(job?.strategy?.["fail-fast"]).toBe(false);
  const download = job?.steps.find((step) => step.uses?.startsWith("actions/download-artifact@"));
  expect(download?.with?.name).toBe("integration-go-daemon-${{ github.sha }}");
  expect(download?.with).not.toHaveProperty("run-id");
  expect(download?.with).not.toHaveProperty("repository");
  expect(job?.steps.some((step) => step.run === "task ci:tests:restore GROUP=daemon")).toBe(true);
  expect(
    job?.steps.some((step) =>
      step.run?.includes('SHARD="$SHARD" BUILD_DIRECTORY="$PWD/dist/ci/go-daemon"'),
    ),
  ).toBe(true);
  const upload = job?.steps.find((step) => step.uses?.startsWith("actions/upload-artifact@"));
  expect(upload?.with?.name).toBe(
    "${{ matrix.kind }}-nat-${{ strategy.job-index }}-${{ github.sha }}",
  );
  expect(upload?.with?.path).toBe("bench-results/${{ matrix.kind }}-nat");
  expect(tasks["ingress-peer:nat"]?.cmds).toEqual([
    expect.objectContaining({
      task: "connector-direct:nat",
      vars: expect.objectContaining({ SCENARIO: '{{default "ingress" .SCENARIO}}' }),
    }),
  ]);
  expect(tasks["connector-direct:nat"]?.cmds.join("\n")).toContain("{{.HARNESS}}");
  expect(tasks["connector-direct:nat"]?.cmds.join("\n")).toContain("--tnl-test-shard='{{.SHARD}}'");
});

test("downloads only exact-named same-run artifacts and fails if a producer fails", () => {
  for (const name of ["postgres", "clients", "binary"]) {
    const job = workflow.jobs[name];
    expect(job?.needs).toEqual(["sdk-build", "go-build"]);
    const downloads = job?.steps.filter((step) =>
      step.uses?.startsWith("actions/download-artifact@"),
    );
    expect(downloads?.length).toBeGreaterThan(0);
    for (const step of downloads ?? []) {
      expect(step.with?.name).toEqual(expect.stringContaining("${{ github.sha }}"));
      expect(step.with).not.toHaveProperty("run-id");
      expect(step.with).not.toHaveProperty("repository");
    }
  }
  expect(workflow.jobs.integration?.needs).toEqual(
    expect.arrayContaining([
      "sdk-build",
      "go-build",
      "postgres",
      "clients",
      "binary",
      "compose",
      "dns",
    ]),
  );
});

for (const name of [
  "publisher-wasm",
  "publisher-native",
  "keepalive",
  "runtime:shard",
  "connections",
  "local-database",
  "management-sdk",
  "tcp-clients",
  "binary",
  "connector-wasm",
]) {
  test(`${name}:run executes its original boundary without building the SDK again`, () => {
    const commands = tasks[`${name}:run`]?.cmds;
    expect(commands?.length).toBeGreaterThan(0);
    expect(commands?.every((command) => typeof command === "string")).toBe(true);
    expect(commands?.join("\n")).toContain("-tnl-test-tier=");
    expect(commands?.join("\n")).not.toContain(":js:build");
    expect(commands?.join("\n")).not.toContain(":py:sync");
  });
}

test("keeps the runtime shard's unique exclusions, tier, and deadline", () => {
  const command = tasks["runtime:shard:run"]?.cmds.join("\n");
  expect(command).toContain("-tnl-test-shard='{{.SHARD}}'");
  expect(command).toContain("-count={{.COUNT}} -timeout=12m -args -tnl-test-tier=integration");
  for (const name of [
    "NativePublisher(Factory|RelayTraffic)",
    "ConnectorDirect",
    "WorkloadTransport(Lifecycle|Closure)",
    "WorkloadHTTPPublicStreamRenewal",
    "PrivateDefaultLeaseCycles",
    "ConnectorRebindingRetainsApplicationAndTarget",
    "ConnectorSourceRebindingRetainsApplicationAndTarget",
    "ConnectorRebindingRetainsPostgresTransaction",
  ])
    expect(command).toContain(name);
});

test("focused runtime selections reach the test binary without changing CI defaults", () => {
  const selection = tasks["runtime:shard:run"];
  expect(selection?.vars).toEqual({
    RUN: '{{default "^TestIntegration" .RUN}}',
    COUNT: '{{default "1" .COUNT}}',
    FLAGS: '{{default "" .FLAGS}}',
  });
  const result = spawnSync(
    "task",
    [
      "--dry",
      "go:test:integration:runtime:shard:run",
      "SHARD=1/1",
      "RUN=^TestIntegrationControlOutageTraffic$",
      "COUNT=5",
      "FLAGS=-shuffle=on",
    ],
    { encoding: "utf8" },
  );
  expect(result.status, result.stderr).toBe(0);
  const command = result.stdout + result.stderr;
  expect(command).toContain("-run='^TestIntegrationControlOutageTraffic$'");
  expect(command).toContain("-count=5 -timeout=12m");
  expect(command).toContain("-race -v -shuffle=on");
  expect(command).toContain("-tnl-test-tier=integration");
});
