import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  reportDailyFailure,
  type DailyFailure,
  type DailyFailureReport,
} from "../ci/daily-failure.ts";

export function readFuzzFailures(directory: string): DailyFailure[] {
  const failures: DailyFailure[] = [];
  let reports = 0;
  function visit(path: string): void {
    for (const entry of readdirSync(path, { withFileTypes: true })) {
      const file = join(path, entry.name);
      if (entry.isDirectory()) visit(file);
      else if (entry.isFile() && entry.name === "summary.json") {
        reports++;
        if (statSync(file).size > 1 << 20) throw new Error("fuzz summary exceeds its size bound");
        const summary: unknown = JSON.parse(readFileSync(file, "utf8"));
        if (
          typeof summary !== "object" ||
          summary === null ||
          !("schema" in summary) ||
          summary.schema !== 1 ||
          !("status" in summary) ||
          !["running", "failed", "passed"].includes(String(summary.status)) ||
          !("results" in summary) ||
          !Array.isArray(summary.results) ||
          summary.results.length > 1000 ||
          !("shard" in summary) ||
          typeof summary.shard !== "string" ||
          !/^\d+\/\d+$/.test(summary.shard)
        )
          throw new Error("invalid fuzz summary");
        if ("error" in summary && typeof summary.error === "string") {
          failures.push({
            target: `Shard ${summary.shard}: discovery or runner failure`,
            detail: summary.error,
          });
        }
        if (summary.status === "running") {
          let target = "";
          if (
            "active" in summary &&
            typeof summary.active === "object" &&
            summary.active !== null &&
            "name" in summary.active &&
            typeof summary.active.name === "string"
          ) {
            target = ` Last active target: ${summary.active.name}.`;
          }
          failures.push({
            target: `Shard ${summary.shard}: incomplete campaign`,
            detail: `The runner stopped before publishing its final result.${target} Check the job for a timeout or cancellation.`,
          });
        }
        for (const result of summary.results) {
          if (
            typeof result !== "object" ||
            result === null ||
            !("package" in result) ||
            typeof result.package !== "string" ||
            !/^github\.com\/madebyentropy\/tnl(?:\/[\w./-]+)?$/.test(result.package) ||
            !("name" in result) ||
            typeof result.name !== "string" ||
            !/^Fuzz[A-Za-z0-9_]+$/.test(result.name) ||
            !("status" in result) ||
            !["passed", "failed"].includes(String(result.status))
          )
            throw new Error("invalid fuzz target result");
          if (result.status === "failed")
            failures.push({
              target: `${result.package} ${result.name}`,
              detail:
                "error" in result && typeof result.error === "string"
                  ? result.error
                  : "See this target's log and any minimized input in the run artifacts.",
            });
        }
      }
    }
  }
  visit(directory);
  if (reports < 4)
    failures.push({
      target: "Missing shard evidence",
      detail: `Found ${reports} of 4 expected reports. A setup, compilation, upload, or infrastructure failure may have prevented reporting. Check the failed job steps.`,
    });
  return failures;
}

export const fuzzFailureReport: DailyFailureReport = {
  marker: "<!-- tnl-daily-fuzz-failure:v1 -->",
  title: "Daily fuzzing failed",
  campaign: "fuzz campaign",
  jobPrefixes: ["Go fuzz"],
  reproduction: [
    "Target logs and any minimized inputs are in the `fuzz-<attempt>-<shard>` artifacts. Reproduce a target with:",
    "",
    "```sh",
    "mise exec -- task go:test:fuzz PACKAGES=./path/to/package FUZZ='^FuzzTarget$' TIME=10m",
    "```",
    "",
    "For a saved input, copy it to the package's `testdata/fuzz/<target>/` directory and run its seed with `task go:test:focused PACKAGES=./path/to/package RUN='^FuzzTarget/<input-hash>$'`.",
  ],
};

if (import.meta.main)
  await reportDailyFailure(fuzzFailureReport, () => readFuzzFailures(process.argv[2] ?? ""));
