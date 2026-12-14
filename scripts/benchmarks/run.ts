import { execFileSync } from "node:child_process";
import { appendFile, mkdir, open, readFile, writeFile } from "node:fs/promises";
import { cpus, release, totalmem } from "node:os";
import { resolve, join } from "node:path";
import { z } from "zod";

import { benchmarkRunSchema, benchmarkRuntimeImageSchema, diagnosticSchema } from "./schema.ts";
import { correctnessFailures, primaryMeasurements, summarizeSamples } from "./results.ts";
import {
  addProfileMetrics,
  benchmarkPlan,
  profileArguments,
  referenceEnvironment,
} from "./profiles.ts";
import { collectProfile } from "./collect.ts";

const output = resolve(process.argv[2] ?? "bench-results/reference");
const plan = benchmarkPlan(process.argv[3] ?? "nightly", process.argv[4]);
const { samples } = plan;
const started = performance.now();
await mkdir(output, { recursive: false });
function command(program: string, args: string[]): string {
  return execFileSync(program, args, { encoding: "utf8", timeout: 30_000 }).trim();
}
const docker = z
  .object({
    NCPU: z.number().int().positive(),
    MemTotal: z.number().int().positive(),
    KernelVersion: z.string().min(1),
  })
  .parse(JSON.parse(command("docker", ["info", "--format", "{{json .}}"])));
const runner = {
  name: process.env.RUNNER_NAME ?? "local",
  os: process.platform,
  arch: process.arch === "x64" ? "amd64" : process.arch,
  cpu: cpus()[0]?.model,
  memory_bytes: totalmem(),
  os_version: process.platform === "darwin" ? command("sw_vers", ["-productVersion"]) : release(),
  go_version: command("go", ["env", "GOVERSION"]),
  docker_version: command("docker", ["version", "--format", "{{.Server.Version}}"]),
  docker_cpus: docker.NCPU,
  docker_memory_bytes: docker.MemTotal,
  docker_kernel: docker.KernelVersion,
};
const commit = command("git", ["rev-parse", "HEAD"]);
function checkSource() {
  if (
    command("git", ["rev-parse", "HEAD"]) !== commit ||
    command("git", ["status", "--porcelain"]) !== ""
  )
    throw new Error(
      `reference benchmarks require a clean checkout of ${commit} throughout measurement`,
    );
}
checkSource();
const observations: Record<string, number[]> = {};
let runtimeImage: string | undefined;
for (let sample = 0; sample < samples; sample++) {
  const repetition: Record<string, number> = {};
  // both forced publisher transports run simultaneously. alternate profile and
  // direct/tunnel order instead of consistently giving a warm machine to WSS.
  const profiles = sample % 2 === 0 ? plan.profiles : plan.profiles.toReversed();
  for (const profile of profiles) {
    const directory = join(output, `${sample + 1}-${profile.id}`);
    console.log(`${plan.mode} ${sample + 1}/${samples}: ${profile.id}`);
    const logPath = join(output, `${sample + 1}-${profile.id}.log`);
    const log = await open(logPath, "wx", 0o600);
    try {
      execFileSync("task", [...profileArguments(profile, directory), `REVERSE=${sample % 2}`], {
        stdio: ["ignore", log.fd, log.fd],
        timeout: 30 * 60_000,
        // resource budgets are part of this suite, not inherited shell settings.
        env: { ...process.env, ...referenceEnvironment },
      });
    } catch (error) {
      console.error(`Reference workload failed; see ${logPath}`);
      throw error;
    } finally {
      await log.close();
    }
    const image = z
      .object({ id: benchmarkRuntimeImageSchema })
      .parse(JSON.parse(await readFile(join(directory, "runtime-image.json"), "utf8")));
    if (runtimeImage !== undefined && image.id !== runtimeImage)
      throw new Error("runtime fixture image changed during measurement");
    runtimeImage = image.id;
    addProfileMetrics(repetition, await collectProfile(profile, directory), plan.mode);
    // preserve completed repetitions even when a later profile fails.
    await writeFile(
      join(output, `repetition-${sample + 1}.json`),
      `${JSON.stringify(repetition, null, 2)}\n`,
    );
  }
  for (const [id, value] of Object.entries(repetition)) (observations[id] ??= []).push(value);
  await writeFile(join(output, "observations.json"), `${JSON.stringify(observations, null, 2)}\n`);
  checkSource();
}
const metrics = Object.fromEntries(
  Object.entries(observations).map(([id, values]) => [id, summarizeSamples(id, values)]),
);
const measurement = {
  commit,
  measured_at: new Date().toISOString(),
  suite_version: 4,
  tier: plan.mode,
  samples,
  runner: { ...runner, runtime_image: runtimeImage },
  metrics,
  observations,
};
const diagnostic = plan.mode === "quick" || plan.mode === "profile";
const result = diagnostic
  ? diagnosticSchema(process.argv[4]).parse({
      ...measurement,
      profiles: plan.profiles.map(({ id }) => id),
    })
  : benchmarkRunSchema.parse(measurement);
const file = join(output, diagnostic ? `${plan.mode}.json` : "run.json");
await writeFile(file, `${JSON.stringify(result, null, 2)}\n`);
console.log(`Benchmark results: ${file}`);
// signal completeness only after saving a validated reference. correctness can
// still fail below, in which case the publisher retains the failed measurement.
if (!diagnostic && process.env.GITHUB_OUTPUT) {
  await appendFile(process.env.GITHUB_OUTPUT, "complete=true\n");
}
const failures = correctnessFailures(metrics);
const minutes = ((performance.now() - started) / 60_000).toFixed(1);
const summary = [
  `### ${plan.mode} · ${minutes} min`,
  "",
  `${plan.profiles.map(({ id }) => id).join(", ")} · ${samples} ${samples === 1 ? "repetition" : "repetitions"}`,
  "",
  ...(diagnostic
    ? [
        "Timings are informational. This run cannot set a performance baseline.",
        "",
        ...failures.map((failure) => `- ${failure}`),
      ]
    : []),
  ...primaryMeasurements(metrics, observations),
  "",
].join("\n");
await writeFile(join(output, "summary.md"), summary);
console.log(summary);
if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, summary);
for (const failure of failures) {
  console.error(failure);
  process.exitCode = 1;
}
