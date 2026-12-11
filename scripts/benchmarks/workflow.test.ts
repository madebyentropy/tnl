import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { parseDocument } from "yaml";
import { z } from "zod";

const source = readFileSync(
  new URL("../../.github/workflows/benchmarks.yml", import.meta.url),
  "utf8",
);
const workflow = z
  .object({
    permissions: z.object({ contents: z.literal("read") }),
    jobs: z.object({
      measure: z.object({
        if: z.string(),
        environment: z.literal("benchmarks"),
        "runs-on": z.array(z.string()),
        steps: z.array(
          z.object({
            name: z.string().optional(),
            uses: z.string().optional(),
            run: z.string().optional(),
            env: z.record(z.string(), z.string()).optional(),
          }),
        ),
      }),
      publish: z.object({
        if: z.string(),
        permissions: z.object({ contents: z.literal("write") }),
        "runs-on": z.literal("ubuntu-latest"),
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
});

test("only a separate hosted main job can write benchmark history", () => {
  expect(workflow.jobs.publish.if).toContain("!cancelled()");
  expect(workflow.jobs.publish.if).toContain("github.ref == 'refs/heads/main'");
  expect(workflow.jobs.publish.if).toContain("needs.measure.outputs.measured == 'true'");
  expect(source).not.toContain("pull_request_target");
  expect(source).not.toContain("persist-credentials: true");
});
