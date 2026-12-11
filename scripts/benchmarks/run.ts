import { execFileSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { cpus, release, totalmem } from "node:os";
import { resolve } from "node:path";
import { z } from "zod";

import { benchmarkRunSchema } from "./schema.ts";
import { summarizeSamples } from "./results.ts";

const output = resolve(process.argv[2] ?? "bench-results/reference");
const samples = 5;
await mkdir(output, { recursive: false });

function command(program: string, args: string[]): string {
  return execFileSync(program, args, { encoding: "utf8", timeout: 30_000 }).trim();
}

const docker = z
  .object({ NCPU: z.number().int().positive(), MemTotal: z.number().int().positive() })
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
};
const commit = command("git", ["rev-parse", "HEAD"]);
const status = command("git", ["status", "--porcelain", "--untracked-files=no"]);
if (process.env.GITHUB_ACTIONS === "true" && status !== "") {
  throw new Error("CI benchmarks require a clean checkout");
}

for (const owner of ["runtime", "control"]) {
  execFileSync("task", [`bench:${owner}`, `RESULTS=${output}`, `SAMPLES=${samples}`], {
    stdio: "inherit",
    timeout: 20 * 60_000,
  });
}

const pointsSchema = z.array(
  z.strictObject({
    id: z.string(),
    values: z.array(z.number().finite().nonnegative()).length(samples),
  }),
);
const metrics: Record<string, number> = {};
for (const name of ["runtime", "control"]) {
  const points = pointsSchema.parse(
    JSON.parse(await readFile(resolve(output, `${name}.json`), "utf8")),
  );
  for (const point of points) {
    if (point.id in metrics) throw new Error(`duplicate benchmark: ${point.id}`);
    metrics[point.id] = summarizeSamples(point.id, point.values);
  }
}
const run = benchmarkRunSchema.parse({
  commit,
  measured_at: new Date().toISOString(),
  suite_version: 1,
  samples,
  runner,
  metrics,
});
await writeFile(resolve(output, "run.json"), `${JSON.stringify(run, null, 2)}\n`);
console.log(`Benchmark results: ${resolve(output, "run.json")}`);
