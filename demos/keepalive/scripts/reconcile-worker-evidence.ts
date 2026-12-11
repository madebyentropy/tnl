import { createReadStream } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";
import * as z from "zod/mini";
import { workerEvidence } from "../tests/worker-evidence.ts";
import { workerTailDecoder } from "../tests/worker-tail.ts";

const { values } = parseArgs({
  options: {
    manifest: { type: "string" },
    campaign: { type: "string" },
    tail: { type: "string" },
    report: { type: "string" },
  },
});
if (!values.manifest || !values.campaign || !values.tail || !values.report)
  throw new Error("pass --manifest, --campaign, --tail and --report");
const release = z
  .object({
    id: z.string().check(z.regex(/^[a-f0-9]{64}$/)),
    assets: z.array(z.object({ path: z.string().check(z.maxLength(160)) })).check(z.maxLength(256)),
  })
  .parse(JSON.parse(await readFile(values.manifest, "utf8")));
const evidence = workerEvidence(
  release.id,
  release.assets.map(({ path }) => path),
);
for await (const line of createInterface({
  input: createReadStream(values.campaign),
  crlfDelay: Infinity,
})) {
  if (line.length > 262_144) {
    evidence.invalid();
    continue;
  }
  try {
    evidence.measured(JSON.parse(line));
  } catch {
    evidence.invalid();
  }
}
// wrangler JSON can be pretty-printed or NDJSON. frame bounded objects in
// memory; neither input nor rejected fields are copied into the report.
const decoder = workerTailDecoder(evidence.ingest, evidence.invalid, evidence.notice);
for await (const chunk of createReadStream(values.tail, { encoding: "utf8" })) {
  decoder.push(chunk);
}
decoder.end();
const result = evidence.snapshot();
await writeFile(values.report, JSON.stringify(result, null, 2) + "\n", { flag: "wx", mode: 0o600 });
console.log(
  JSON.stringify({
    measuredComplete: result.measuredComplete,
    missingFinals: result.missingFinals,
    missingAttemptStarts: result.missingAttemptStarts,
  }),
);
if (!result.measuredComplete) process.exitCode = 1;
