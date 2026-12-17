import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { reportDailyFailure, type DailyFailure } from "../ci/daily-failure.ts";

const timings = z
  .array(z.object({ phase: z.string().regex(/^[a-z-]+$/), passed: z.boolean() }))
  .max(16);

function evidence(path: string): unknown {
  if (statSync(path).size > 16384) throw new Error("oversized network evidence");
  return JSON.parse(readFileSync(path, "utf8"));
}

// only report scenario names and phase outcomes. process logs stay in the artifact.
export function readNetworkFailures(directory: string): DailyFailure[] {
  const failures: DailyFailure[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const name = /^(nightly-[a-z0-9-]{1,64})-\d+-[a-f0-9]{6}$/.exec(entry.name)?.[1];
    if (!entry.isDirectory() || !name) continue;
    const path = join(directory, entry.name, "timings.json");
    let detail: string;
    try {
      const phases = timings.parse(evidence(path));
      const failed = phases.filter((p) => !p.passed).map((p) => p.phase);
      if (
        !failed.length &&
        phases.at(-1)?.phase === "cleanup" &&
        phases.some((p) => p.phase === "application")
      )
        continue;
      detail = failed.length
        ? `Failed phases: ${failed.join(", ")}.`
        : `Incomplete run. Last phase: ${phases.at(-1)?.phase ?? "none"}.`;
    } catch {
      detail = "Missing or invalid phase timings.";
    }
    let reproduce = `SCENARIO=${name}`;
    if (
      name.endsWith("-mixed") ||
      ["nightly-mobility", "nightly-degradation", "nightly-composed"].includes(name)
    ) {
      try {
        const { seed } = z
          .object({ scenario: z.literal(name), seed: z.string().regex(/^\d{1,20}$/) })
          .parse(evidence(join(directory, entry.name, "trace.json")));
        reproduce += ` SEED=${seed}`;
      } catch {
        failures.push({
          target: name,
          detail: `${detail} Missing or invalid trace. Check the job log for the seed.`,
        });
        continue;
      }
    }
    failures.push({
      target: name,
      detail: `${detail}\nEvidence: ${entry.name}\nReproduce: mise exec -- task go:test:integration:network-nightly ${reproduce}`,
    });
  }
  return failures.length
    ? failures
    : [
        {
          target: "Network job failed",
          detail: "Check setup, timeouts, cleanup and evidence upload.",
        },
      ];
}

if (import.meta.main)
  await reportDailyFailure(
    {
      marker: "<!-- tnl-nightly-network-failure:v1 -->",
      title: "Nightly network lab failed",
      campaign: "network lab",
      jobPrefixes: ["Network resilience"],
      reproduction: [
        "See `network-results-<attempt>` for the scenario, timeline, router counters and logs.",
        "To replay the recorded steps, run `mise exec -- task go:test:integration:network-nightly REPLAY=path/to/trace.json`.",
      ],
    },
    () => readNetworkFailures(process.argv[2] ?? ""),
  );
