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
  id: z.string().optional(),
  uses: z.string().optional(),
  run: z.string().optional(),
  env: z.record(z.string(), z.string()).optional(),
  with: z.record(z.string(), z.union([z.string(), z.boolean(), z.number().finite()])).optional(),
});
const workflow = z
  .object({
    permissions: z.object({ contents: z.literal("read") }),
    jobs: z.object({
      measure: z.object({
        if: z.string(),
        environment: z.literal("benchmarks"),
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
    }),
  })
  .parse(parseDocument(source).toJS());

test("the Mac is opt-in and never runs fork pull requests automatically", () => {
  expect(workflow.jobs.measure.if).toContain("vars.BENCHMARK_RUNNER_ENABLED == 'true'");
  expect(workflow.jobs.measure.if).toContain(
    "github.event.pull_request.head.repo.full_name == github.repository",
  );
  expect(workflow.jobs.measure["runs-on"]).toEqual(["self-hosted", "macOS", "tnl-benchmark"]);
  expect(workflow.jobs.measure.steps.flatMap((step) => Object.keys(step.env ?? {}))).not.toContain(
    "GH_TOKEN",
  );
  expect(
    workflow.jobs.measure.steps.find((step) => step.name === "Measure reference workloads")?.run,
  ).toBe("task bench RESULTS=bench-results/ci");
  expect(JSON.stringify(workflow.jobs.measure)).not.toContain("BENCHMARK_APP");
});

test("a required regression gate is separate from enabling the runner", () => {
  expect(
    workflow.jobs.measure.steps.find((step) => step.name === "Check for regressions")?.env,
  ).toEqual({ BENCHMARK_GATE_ENABLED: "${{ vars.BENCHMARK_GATE_ENABLED }}" });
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
