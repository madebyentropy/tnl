import { appendFile, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { z } from "zod";

import {
  benchmarkHistorySchema,
  benchmarkHistoryURL,
  benchmarkRunSchema,
  fullBenchmarkHistoryURL,
  type BenchmarkHistory,
} from "./schema.ts";
import { benchmarkComparisonSchema, compareBenchmarks, isMainBenchmarkRun } from "./results.ts";

const path = z.string().min(1).parse(process.argv[2]);
const run = benchmarkRunSchema.parse(JSON.parse(await readFile(path, "utf8")));
let history: BenchmarkHistory = { schema_version: 2, runs: [] };
const url = run.tier === "nightly" ? benchmarkHistoryURL : fullBenchmarkHistoryURL;
const response = await fetch(url, { signal: AbortSignal.timeout(15_000) });
if (response.status !== 404) {
  if (!response.ok) throw new Error(`benchmark history returned HTTP ${response.status}`);
  history = benchmarkHistorySchema.parse(await response.json());
}
const { baseline, failures, regressions } = compareBenchmarks(run, history);
const bootstrap = isMainBenchmarkRun(process.env.GITHUB_REF, process.env.GITHUB_EVENT_NAME);
const missing = !baseline && !bootstrap;
const enforce = run.tier === "nightly" && process.env.BENCHMARK_V4_GATE_ENABLED === "true";
await writeFile(
  join(dirname(path), "comparison.json"),
  `${JSON.stringify(
    benchmarkComparisonSchema.parse({
      commit: run.commit,
      baseline: baseline?.commit,
      failures,
      regressions,
      enforced: enforce,
    }),
    null,
    2,
  )}\n`,
);
const summary = [
  `### ${run.tier} benchmarks · suite ${run.suite_version}`,
  "",
  ...failures.map((failure) => `- ${failure}`),
  ...(!enforce ? ["Performance is report-only. Correctness checks are required.", ""] : []),
  baseline
    ? `Compared with \`${baseline.commit.slice(0, 7)}\` on the same reference machine.`
    : "No matching reference measurement yet.",
  "",
  ...(missing
    ? ["Run the benchmark workflow on main first. Environment changes need a new main reference."]
    : regressions.length
      ? regressions.map((regression) => `- ${regression}`)
      : [
          baseline
            ? "No regressions above 10%."
            : failures.length
              ? "This measurement cannot become a reference."
              : "First reference for this environment.",
        ]),
  "",
].join("\n");
console.log(summary);
if (process.env.GITHUB_STEP_SUMMARY) {
  await appendFile(process.env.GITHUB_STEP_SUMMARY, summary);
}
if (failures.length || (enforce && (missing || regressions.length !== 0))) process.exitCode = 1;
