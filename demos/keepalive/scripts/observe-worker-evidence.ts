import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import * as z from "zod/mini";
import { workerEvidence } from "../tests/worker-evidence.ts";
import { workerTailDecoder } from "../tests/worker-tail.ts";

const { values } = parseArgs({
  options: {
    manifest: { type: "string" },
    script: { type: "string" },
    seconds: { type: "string" },
  },
});
if (!values.manifest || !values.script || !values.seconds)
  throw new Error("pass --manifest, --script and --seconds");
const seconds = z.int().check(z.minimum(1), z.maximum(1800)).parse(Number(values.seconds));
const script = z
  .string()
  .check(z.regex(/^[a-zA-Z0-9_-]{1,64}$/))
  .parse(values.script);
const release = z
  .object({
    id: z.string().check(z.regex(/^[a-f0-9]{64}$/)),
    assets: z.array(z.object({ path: z.string().check(z.maxLength(160)) })).check(z.maxLength(256)),
  })
  .parse(JSON.parse(await readFile(values.manifest, "utf8")));
const emit = (value: object) => console.log(JSON.stringify(value));
const evidence = workerEvidence(
  release.id,
  release.assets.map(({ path }) => path),
  24_000,
  emit,
);
// this subscribes to existing logs only. it sends no application requests and
// changes no Worker logging or sampling configuration.
const child = spawn(
  "wrangler",
  ["tail", script, "--format=json", "--status=ok", "--sampling-rate=1"],
  {
    stdio: ["ignore", "pipe", "pipe"],
  },
);
let reason: "deadline" | "signal" | "denied" | "exited" | "start_failed" = "exited";
let stopping = false;
let force: ReturnType<typeof setTimeout> | undefined;
function stop(value: typeof reason) {
  if (stopping) return;
  stopping = true;
  reason = value;
  child.kill("SIGINT");
  force = setTimeout(() => child.kill("SIGKILL"), 5000);
}
const decoder = workerTailDecoder(evidence.ingest, evidence.invalid, (text) => {
  if (evidence.notice(text) === "authentication_denied") stop("denied");
});
const errors = workerTailDecoder(
  () => evidence.notice("unclassified CLI object"),
  evidence.invalid,
  (text) => {
    if (evidence.notice(text) === "authentication_denied") stop("denied");
  },
);
child.stdout.setEncoding("utf8").on("data", (chunk: string) => decoder.push(chunk));
child.stderr.setEncoding("utf8").on("data", (chunk: string) => errors.push(chunk));
const interrupt = () => stop("signal");
process.on("SIGINT", interrupt);
process.on("SIGTERM", interrupt);
const deadline = setTimeout(() => stop("deadline"), seconds * 1000);
child.once("error", () => {
  reason = "start_failed";
});
child.once("close", (code) => {
  clearTimeout(deadline);
  clearTimeout(force);
  process.off("SIGINT", interrupt);
  process.off("SIGTERM", interrupt);
  decoder.end();
  errors.end();
  const {
    invalidRecords,
    capacityExhausted,
    duplicates,
    conflictingFinals,
    warnings,
    parserHealthy,
  } = evidence.snapshot();
  emit({
    event: "worker_tail_summary",
    reason,
    invalidRecords,
    capacityExhausted,
    duplicates,
    conflictingFinals,
    warnings,
  });
  if (
    !parserHealthy ||
    warnings.authentication_denied > 0 ||
    reason === "start_failed" ||
    (reason === "exited" && code !== 0)
  )
    process.exitCode = 1;
});
