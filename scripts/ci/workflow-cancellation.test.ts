import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { parseDocument } from "yaml";
import * as z from "zod";

const jobSchema = z.object({
  name: z.string().optional(),
  if: z.string().optional(),
  needs: z.union([z.string(), z.array(z.string())]).optional(),
  permissions: z.record(z.string(), z.unknown()).optional(),
  steps: z.array(z.object({ name: z.string().optional(), run: z.string().optional() })).optional(),
});
const workflowSchema = z.object({
  on: z.union([z.string(), z.record(z.string(), z.unknown())]),
  concurrency: z
    .object({ group: z.string(), "cancel-in-progress": z.union([z.boolean(), z.string()]) })
    .optional(),
  jobs: z.record(z.string(), jobSchema),
});
const directory = new URL("../../.github/workflows/", import.meta.url);
const workflows = new Map(
  readdirSync(directory)
    .filter((path) => path.endsWith(".yml"))
    .map((path) => {
      const source: unknown = parseDocument(readFileSync(new URL(path, directory), "utf8")).toJS();
      return [path, workflowSchema.parse(source)] as const;
    }),
);

describe("superseded pull request runs", () => {
  for (const [path, workflow] of workflows) {
    const pullRequest =
      workflow.on === "pull_request" ||
      (typeof workflow.on === "object" && "pull_request" in workflow.on);
    if (!pullRequest) continue;
    test(`${path} cancels only earlier runs of the same PR and workflow`, () => {
      if (path === "fuzz.yml") {
        expect(workflow.concurrency?.group).toBe(
          "${{ github.event_name == 'pull_request' && format('{0}-{1}', github.workflow, github.ref) || 'tnl-performance-machine' }}",
        );
      } else {
        expect(workflow.concurrency?.group).toContain("${{ github.workflow }}");
        expect(workflow.concurrency?.group).toContain("${{ github.ref }}");
      }
      expect(workflow.concurrency?.["cancel-in-progress"]).toBe(
        "${{ github.event_name == 'pull_request' }}",
      );
    });
  }

  test("dependent jobs do not survive workflow cancellation", () => {
    const gates: string[] = [];
    for (const [path, workflow] of workflows) {
      if (
        workflow.on !== "pull_request" &&
        (typeof workflow.on !== "object" || !("pull_request" in workflow.on))
      )
        continue;
      for (const [id, job] of Object.entries(workflow.jobs)) {
        if (job.needs === undefined) continue;
        if (job.if === undefined) continue;
        if (path === "fuzz.yml" && id === "report") {
          expect(job.if).toBe(
            "always() && github.event_name == 'schedule' && needs.fuzz.result != 'success' && needs.fuzz.result != 'skipped'",
          );
          continue;
        }
        gates.push(`${path}:${id}`);
        expect(job.if, `${path}:${id}`).toBe(
          path === "fuzz.yml" && id === "gate"
            ? "${{ !cancelled() && (github.event_name == 'pull_request' || needs.fuzz.result != 'skipped') }}"
            : "${{ !cancelled() }}",
        );
      }
    }
    expect(gates.sort()).toEqual([
      "checks.yml:go-linux",
      "checks.yml:go-macos",
      "checks.yml:go-race",
      "fuzz.yml:gate",
      "integration.yml:integration",
      "load.yml:load",
    ]);
  });

  test("the connect fixture still cleans up after cancellation", () => {
    const source = readFileSync(new URL("connect.yml", directory), "utf8");
    expect(source).toContain("if: always() && steps.fixture.outcome == 'success'");
    expect(source).toContain("run: task connect:fixture:stop-oidc");
  });
});

const gates = [
  {
    workflow: "fuzz.yml",
    id: "gate",
    name: "Go fuzz",
    needs: ["fuzz"],
  },
  {
    workflow: "checks.yml",
    id: "go-linux",
    name: "Go (Linux)",
    needs: ["go-linux-checks", "go-linux-tests"],
  },
  {
    workflow: "checks.yml",
    id: "go-macos",
    name: "Go (macOS)",
    needs: ["go-macos-tests", "go-macos-keychain"],
  },
  {
    workflow: "checks.yml",
    id: "go-race",
    name: "Go race",
    needs: ["go-race-tests"],
  },
  {
    workflow: "integration.yml",
    id: "integration",
    name: "Go integration",
    needs: [
      "sdk-build",
      "go-build",
      "postgres",
      "clients",
      "binary",
      "compose",
      "dns",
      "connector-nat",
    ],
  },
  {
    workflow: "load.yml",
    id: "load",
    name: "Load tests",
    needs: ["database", "database-pooler", "runtime", "benchmark-quick", "runtime-extended"],
  },
] as const;

for (const gate of gates) {
  describe(`${gate.name} still rejects unsuccessful dependencies`, () => {
    const workflow = workflows.get(gate.workflow);
    const job = workflow?.jobs[gate.id];
    const command = z
      .string()
      .min(1)
      .parse(job?.steps?.find((step) => step.run)?.run);

    function check(replacement?: { dependency: string; result: string }, event = "pull_request") {
      const quickRequired = event === "pull_request";
      const extendedRequired = event === "schedule" || event === "workflow_dispatch";
      const results = Object.fromEntries(
        gate.needs.map((dependency) => [
          dependency,
          {
            result:
              dependency === replacement?.dependency
                ? replacement.result
                : (dependency === "runtime-extended" && !extendedRequired) ||
                    (dependency === "benchmark-quick" && !quickRequired)
                  ? "skipped"
                  : "success",
          },
        ]),
      );
      return spawnSync("bash", ["--noprofile", "--norc", "-e", "-o", "pipefail", "-c", command], {
        encoding: "utf8",
        timeout: 5000,
        env: {
          ...process.env,
          RESULTS: JSON.stringify(results),
          QUICK_REQUIRED: String(quickRequired),
          EXTENDED_REQUIRED: String(extendedRequired),
          GITHUB_STEP_SUMMARY: "/dev/null",
        },
      });
    }

    test("keeps the existing required name and dependency set", () => {
      expect(job?.name).toBe(gate.name);
      expect(job?.needs).toEqual(gate.needs);
      expect(job?.permissions).toEqual({});
    });

    test("passes only when every required dependency passes", () => {
      const result = check();
      expect(result.status, result.stderr).toBe(0);
    });

    for (const dependency of gate.needs) {
      test.each(["failure", "cancelled", "skipped", "timed_out"])(
        `${dependency} result %s cannot turn the gate green`,
        (result) => {
          const checked = check(
            { dependency, result },
            dependency === "runtime-extended" ? "schedule" : "pull_request",
          );
          expect(checked.error).toBeUndefined();
          expect(checked.status, checked.stderr).not.toBe(0);
        },
      );
    }

    if (gate.id === "load") {
      test.each(["schedule", "workflow_dispatch", "push"])("skips the PR check on %s", (event) => {
        const result = check(undefined, event);
        expect(result.status, result.stderr).toBe(0);
      });
    }
  });
}
