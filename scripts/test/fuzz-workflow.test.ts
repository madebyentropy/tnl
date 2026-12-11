import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { parse } from "yaml";

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("expected workflow mapping");
  }
  return value as Record<string, unknown>;
}

test("PR smoke, daily deep, and manual fuzz campaigns share automatic discovery", () => {
  const workflow = record(parse(readFileSync(".github/workflows/fuzz.yml", "utf8")));
  const triggers = record(workflow.on);
  expect(triggers).toHaveProperty("pull_request");
  expect(triggers.schedule).toEqual([{ cron: "0 8 * * *" }]);
  expect(record(record(record(triggers.workflow_dispatch).inputs).time).default).toBe("10m");
  expect(workflow.permissions).toEqual({ contents: "read" });
  const jobs = record(workflow.jobs);
  const fuzz = record(jobs.fuzz);
  expect(fuzz.if).toBe(
    "github.event_name == 'pull_request' || (github.ref == 'refs/heads/main' && vars.BENCHMARK_RUNNER_ENABLED == 'true')",
  );
  expect(fuzz["runs-on"]).toBe(
    '${{ fromJSON(github.event_name == \'pull_request\' && \'["ubuntu-latest"]\' || \'["self-hosted","macOS","tnl-benchmark"]\') }}',
  );
  expect(record(record(fuzz.strategy).matrix).shard).toEqual([1, 2, 3, 4]);
  expect(record(fuzz.strategy)["fail-fast"]).toBe(false);
  expect(record(fuzz.strategy)["max-parallel"]).toBe(
    "${{ github.event_name == 'pull_request' && 4 || 1 }}",
  );
  expect(workflow.concurrency).toEqual({
    group:
      "${{ github.event_name == 'pull_request' && format('{0}-{1}', github.workflow, github.ref) || 'tnl-performance-machine' }}",
    "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
  });
  expect(record(jobs.gate).if).toBe(
    "${{ !cancelled() && (github.event_name == 'pull_request' || needs.fuzz.result != 'skipped') }}",
  );
  const steps = fuzz.steps;
  if (!Array.isArray(steps)) throw new Error("missing fuzz steps");
  const run = record(steps.find((step: unknown) => record(step).id === "fuzz"));
  expect(record(run.env).FUZZ_TIME).toContain("inputs.time");
  expect(record(run.env).FUZZ_TIME).toContain("'2m'");
  expect(record(run.env).FUZZ_TIME).toContain("'15s'");
  expect(run.run).toContain("task go:test:fuzz");
  const save = record(
    steps.find((step: unknown) => record(step).name === "Save trusted fuzz corpus"),
  );
  expect(save.if).toContain("github.event_name == 'schedule'");
  const upload = record(
    steps.find((step: unknown) => record(step).name === "Upload fuzz evidence"),
  );
  expect(upload.if).toBe("always()");
  expect(record(upload.with)).toMatchObject({ "retention-days": 30 });
  expect(record(upload.with).name).toContain("github.run_attempt");
  const report = record(jobs.report);
  expect(report.if).toContain("always()");
  expect(report.if).toContain("github.event_name == 'schedule'");
  expect(report.if).toContain("needs.fuzz.result != 'success'");
  expect(report.if).toContain("needs.fuzz.result != 'skipped'");
  expect(report.permissions).toEqual({ actions: "read", contents: "read", issues: "write" });
  expect(fuzz).not.toHaveProperty("permissions");
  const task = readFileSync("tasks/go.yml", "utf8");
  expect(task).toContain("node scripts/test/go-fuzz.ts");
  expect(task).toContain('--tnl-fuzz-time="$FUZZ_TIME"');
  expect(task).not.toContain("test:fuzz:publisherproof");
  expect(task).not.toMatch(/-fuzz='\^Fuzz/);
});
