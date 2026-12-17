import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { parseDocument } from "yaml";

test("only trusted main runs share the performance machine and only hosted reporting can write issues", () => {
  const workflow: unknown = parseDocument(
    readFileSync(new URL("../../.github/workflows/network.yml", import.meta.url), "utf8"),
  ).toJS();
  const artifact = { name: "network-results-${{ github.run_attempt }}" };
  expect(workflow).toEqual({
    name: "Network",
    on: {
      schedule: [{ cron: "17 11 * * *" }],
      workflow_dispatch: {
        inputs: { suite: expect.anything(), scenario: expect.anything(), seed: expect.anything() },
      },
    },
    concurrency: { group: "tnl-performance-machine", "cancel-in-progress": false },
    permissions: { contents: "read" },
    jobs: {
      network: {
        name: "Network resilience",
        if: "github.ref == 'refs/heads/main'",
        "runs-on": ["self-hosted", "Linux", "tnl-benchmark"],
        "timeout-minutes": 90,
        steps: expect.arrayContaining([
          expect.objectContaining({
            env: {
              SUITE: "${{ inputs.suite }}",
              SCENARIO: "${{ inputs.scenario }}",
              SEED: "${{ github.event_name == 'schedule' && github.run_id || inputs.seed }}",
            },
            run: expect.stringContaining("task go:test:integration:network-nightly"),
          }),
          expect.objectContaining({
            if: "always()",
            with: expect.objectContaining({
              ...artifact,
              path: "bench-results/network-nightly",
              "retention-days": 30,
            }),
          }),
        ]),
      },
      report: expect.objectContaining({
        needs: "network",
        if: "always() && github.event_name == 'schedule' && needs.network.result != 'success' && needs.network.result != 'skipped'",
        "runs-on": "ubuntu-latest",
        permissions: { actions: "read", contents: "read", issues: "write" },
        steps: expect.arrayContaining([
          expect.objectContaining({ with: expect.objectContaining(artifact) }),
          expect.objectContaining({
            run: 'node scripts/test/network-report.ts "$RUNNER_TEMP/network-reports"',
          }),
        ]),
      }),
    },
  });
});
