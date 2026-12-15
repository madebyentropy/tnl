import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { parseDocument } from "yaml";
import { z } from "zod";

const source = readFileSync(
  new URL("../../.github/workflows/benchmarks.yml", import.meta.url),
  "utf8",
);
const stepSchema = z.object({
  name: z.string().optional(),
  if: z.string().optional(),
  id: z.string().optional(),
  uses: z.string().optional(),
  run: z.string().optional(),
  env: z.record(z.string(), z.string()).optional(),
  with: z.record(z.string(), z.union([z.string(), z.boolean(), z.number().finite()])).optional(),
});
const workflow = z
  .object({
    on: z.strictObject({
      schedule: z.array(z.object({ cron: z.literal("17 9 * * *") })).length(1),
      workflow_dispatch: z.object({
        inputs: z.object({
          tier: z.object({
            type: z.literal("choice"),
            options: z.tuple([z.literal("nightly"), z.literal("full")]),
            default: z.literal("nightly"),
          }),
        }),
      }),
    }),
    concurrency: z.object({
      group: z.literal("tnl-performance-machine"),
      "cancel-in-progress": z.literal(false),
    }),
    permissions: z.object({ contents: z.literal("read") }),
    jobs: z.object({
      measure: z.object({
        if: z.string(),
        environment: z.never().optional(),
        permissions: z.never().optional(),
        "timeout-minutes": z.literal("${{ inputs.tier == 'full' && 480 || 120 }}"),
        "runs-on": z.array(z.string()),
        steps: z.array(stepSchema),
      }),
      publish: z.object({
        if: z.string(),
        permissions: z.object({ contents: z.literal("read") }),
        "runs-on": z.literal("ubuntu-latest"),
        environment: z.literal("benchmark-publishing"),
        steps: z.array(stepSchema),
      }),
      report: z.object({
        if: z.string(),
        needs: z.array(z.string()),
        "runs-on": z.literal("ubuntu-latest"),
        "timeout-minutes": z.literal(5),
        permissions: z.strictObject({
          actions: z.literal("read"),
          contents: z.literal("read"),
          issues: z.literal("write"),
        }),
        steps: z.array(stepSchema),
      }),
    }),
  })
  .parse(parseDocument(source).toJS());

test("trusted nightly and manual main runs use the dedicated Linux runner", () => {
  expect(workflow.jobs.measure.if).toBe("github.ref == 'refs/heads/main'");
  expect(source).not.toContain("BENCHMARK_RUNNER_ENABLED");
  expect(Object.keys(workflow.on)).toEqual(["schedule", "workflow_dispatch"]);
  expect(workflow.jobs.measure["runs-on"]).toEqual(["self-hosted", "Linux", "tnl-benchmark"]);
  expect(workflow.jobs.measure.steps.flatMap((step) => Object.keys(step.env ?? {}))).not.toContain(
    "GH_TOKEN",
  );
  expect(workflow.jobs.measure.steps.find((step) => step.id === "measured")).toMatchObject({
    env: { BENCH_TASK: "${{ inputs.tier == 'full' && 'bench:full' || 'bench' }}" },
    run: 'task "$BENCH_TASK" RESULTS=bench-results/ci',
  });
  expect(JSON.stringify(workflow.jobs.measure)).not.toContain("BENCHMARK_APP");
});

test("the required PR load check verifies delivery on hosted Linux without publishing timings", () => {
  const load = z
    .object({
      permissions: z.strictObject({ contents: z.literal("read") }),
      jobs: z.object({
        "benchmark-quick": z.object({
          if: z.literal("github.event_name == 'pull_request'"),
          "runs-on": z.literal("ubuntu-latest"),
          permissions: z.never().optional(),
          environment: z.never().optional(),
          steps: z.array(stepSchema),
        }),
        load: z.object({ steps: z.array(stepSchema) }),
      }),
    })
    .parse(
      parseDocument(
        readFileSync(new URL("../../.github/workflows/load.yml", import.meta.url), "utf8"),
      ).toJS(),
    );
  const quick = load.jobs["benchmark-quick"];
  expect(quick.steps.flatMap((step) => step.run ?? [])).toEqual([
    "task bench:quick RESULTS=bench-results/quick",
  ]);
  expect(
    quick.steps.find((step) => step.uses?.startsWith("actions/upload-artifact@")),
  ).toMatchObject({
    if: "always()",
    with: { name: "benchmark-quick-${{ github.run_attempt }}", "retention-days": 30 },
  });
  expect(load.jobs.load.steps[0]?.env?.QUICK_REQUIRED).toBe(
    "${{ github.event_name == 'pull_request' }}",
  );
});

test("nightly and manual workflows share the fuzz machine lock without cancelling live work", () => {
  const fuzz = z
    .object({
      concurrency: z.object({ group: z.string(), "cancel-in-progress": z.string() }),
    })
    .parse(
      parseDocument(
        readFileSync(new URL("../../.github/workflows/fuzz.yml", import.meta.url), "utf8"),
      ).toJS(),
    );
  expect(fuzz.concurrency.group).toBe(
    "${{ github.event_name == 'pull_request' && format('{0}-{1}', github.workflow, github.ref) || 'tnl-performance-machine' }}",
  );
  expect(fuzz.concurrency["cancel-in-progress"]).toBe("${{ github.event_name == 'pull_request' }}");
  expect(workflow.concurrency).toEqual({
    group: "tnl-performance-machine",
    "cancel-in-progress": false,
  });
});

test("preserves attempt-specific evidence even if setup or measurement fails", () => {
  const upload = workflow.jobs.measure.steps.find((step) => step.name === "Retain measurements");
  expect(upload?.with).toMatchObject({
    name: "benchmark-results-${{ github.run_attempt }}",
    "retention-days": 30,
  });
  expect(
    workflow.jobs.publish.steps.find((step) => step.uses?.startsWith("actions/download-artifact@"))
      ?.with?.name,
  ).toBe(upload?.with?.name);
});

test("reports nightly measurement and publishing failures only from a hosted job", () => {
  const report = workflow.jobs.report;
  expect(report.needs).toEqual(["measure", "publish"]);
  expect(report.if).toBe(
    "always() && github.event_name == 'schedule' && needs.measure.result != 'skipped' && (needs.measure.result != 'success' || needs.publish.result != 'success')",
  );
  expect(report.steps.find((step) => step.name === "Open or update assigned issue")?.run).toBe(
    'node scripts/benchmarks/report.ts "$RUNNER_TEMP/benchmark-reports"',
  );
});

test("complete failures still get compared and suite 5 requires independent qualification", () => {
  expect(
    workflow.jobs.measure.steps.find((step) => step.name === "Check for regressions"),
  ).toMatchObject({
    if: "${{ !cancelled() && steps.measured.outputs.complete == 'true' }}",
    env: { BENCHMARK_V5_GATE_ENABLED: "${{ vars.BENCHMARK_V5_GATE_ENABLED }}" },
  });
});

test("only a separate hosted main job can write benchmark history", () => {
  expect(workflow.jobs.publish.if).toContain("!cancelled()");
  expect(workflow.jobs.publish.if).toContain("github.ref == 'refs/heads/main'");
  expect(workflow.jobs.publish.if).toContain("needs.measure.outputs.measured == 'true'");
  expect(source).not.toContain("pull_request_target");
  expect(source).not.toContain("persist-credentials: true");
});

test("the hosted publisher uses a repository-scoped app token from its own environment", () => {
  const token = workflow.jobs.publish.steps.find((step) => step.id === "publisher-token");
  expect(token?.uses).toBe(
    "actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc",
  );
  expect(token?.with).toEqual({
    "client-id": "${{ vars.BENCHMARK_APP_CLIENT_ID }}",
    "private-key": "${{ secrets.BENCHMARK_APP_PRIVATE_KEY }}",
    owner: "${{ github.repository_owner }}",
    repositories: "${{ github.event.repository.name }}",
    "permission-contents": "write",
  });
  expect(
    workflow.jobs.publish.steps.find((step) => step.name === "Publish reference history")?.env,
  ).toEqual({ GH_TOKEN: "${{ steps.publisher-token.outputs.token }}" });
});
