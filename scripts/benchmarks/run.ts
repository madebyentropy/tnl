import { execFileSync } from "node:child_process";
import { mkdir, open, readFile, writeFile } from "node:fs/promises";
import { cpus, release, totalmem } from "node:os";
import { resolve, join } from "node:path";
import { z } from "zod";

import { benchmarkRunSchema, benchmarkRuntimeImageSchema } from "./schema.ts";
import { summarizeSamples } from "./results.ts";
import { referenceProfiles, profileArguments, referenceEnvironment } from "./profiles.ts";
import { collectProfile } from "./collect.ts";

const output = resolve(process.argv[2] ?? "bench-results/reference");
const samples = 3;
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
if (command("git", ["status", "--porcelain"]) !== "")
  throw new Error(
    "reference benchmarks require a clean checkout so the recorded commit identifies the measured code",
  );
const observations: Record<string, number[]> = {};
let runtimeImage: string | undefined;
for (let sample = 0; sample < samples; sample++) {
  const repetition: Record<string, number> = {};
  // both forced publisher transports run simultaneously. alternate profile and
  // direct/tunnel order instead of consistently giving a warm machine to WSS.
  const profiles = sample % 2 === 0 ? referenceProfiles : referenceProfiles.toReversed();
  for (const profile of profiles) {
    const directory = join(output, `${sample + 1}-${profile.id}`);
    console.log(`Reference ${sample + 1}/${samples}: ${profile.id}`);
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
    for (const [id, value] of Object.entries(await collectProfile(profile, directory))) {
      if (id === "load.rate") repetition[id] = Math.max(repetition[id] ?? 0, value);
      else {
        if (id in repetition) throw new Error(`duplicate reference metric: ${id}`);
        repetition[id] = value;
      }
    }
    // preserve completed repetitions even when a later profile fails.
    await writeFile(
      join(output, `repetition-${sample + 1}.json`),
      `${JSON.stringify(repetition, null, 2)}\n`,
    );
  }
  for (const [id, value] of Object.entries(repetition)) (observations[id] ??= []).push(value);
  await writeFile(join(output, "observations.json"), `${JSON.stringify(observations, null, 2)}\n`);
}
if (
  command("git", ["rev-parse", "HEAD"]) !== commit ||
  command("git", ["status", "--porcelain"]) !== ""
)
  throw new Error("reference source changed during measurement");
const metrics = Object.fromEntries(
  Object.entries(observations).map(([id, values]) => [id, summarizeSamples(id, values)]),
);
const run = benchmarkRunSchema.parse({
  commit,
  measured_at: new Date().toISOString(),
  suite_version: 2,
  samples,
  runner: { ...runner, runtime_image: runtimeImage },
  metrics,
  observations,
});
await writeFile(join(output, "run.json"), `${JSON.stringify(run, null, 2)}\n`);
console.log(`Benchmark results: ${join(output, "run.json")}`);
