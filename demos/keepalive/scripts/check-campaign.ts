import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { open, readFile } from "node:fs/promises";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";
import { build } from "esbuild";
import * as z from "zod/mini";
import {
  campaignPlan,
  campaignInfrastructure,
  loadWorkerSchema,
  readerSSH,
} from "../tests/campaign.ts";
import { parseRelease, readBytes } from "../src/release.ts";
import { periodic } from "../tests/measure.ts";

const { values } = parseArgs({
  options: {
    config: { type: "string" },
    manifest: { type: "string" },
    report: { type: "string" },
    "approve-production-campaign": { type: "boolean", default: false },
    "infrastructure-report": { type: "string" },
  },
});
assert(
  values.config && values.manifest && values.report,
  "pass --config, --manifest, and a new --report",
);
assert(
  values["infrastructure-report"],
  "pass the running infrastructure observer's --infrastructure-report",
);
assert(
  values["approve-production-campaign"],
  "this command sends aggregate load to production; explicit approval is required",
);
assert(process.env.KEEPALIVE_LOAD_WORKERS, "run inside the regional worker owner");
const release = await parseRelease(JSON.parse(await readFile(values.manifest, "utf8")));
const plan = campaignPlan(JSON.parse(await readFile(values.config, "utf8")), release);
const inventory = z
  .array(loadWorkerSchema)
  .parse(JSON.parse(await readFile(process.env.KEEPALIVE_LOAD_WORKERS, "utf8")));
const readers = plan.config.readers.map((reader) => {
  const matches = inventory.filter(
    (worker) =>
      worker.id === reader.id && worker.region === reader.region && worker.role === "reader",
  );
  assert(matches.length === 1, "campaign readers must match the running owned inventory");
  const worker = matches[0];
  assert(worker);
  return worker;
});
const bundle = await build({
  entryPoints: [new URL("../tests/campaign-reader.ts", import.meta.url).pathname],
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node24",
  minify: true,
  write: false,
});
const output = bundle.outputFiles[0];
assert(output);
const code = output.text;
assert(Buffer.byteLength(code) < 120_000, "remote reader exceeds the bounded SSH command size");
const report = await open(values.report, "wx", 0o600);
const campaign = randomUUID();
const lifetime = new AbortController();
const failures: unknown[] = [];
let writes = Promise.resolve();
let queued = 0;
const emit = (event: string, fields: Record<string, unknown>) => {
  if (queued >= 4_096) {
    failures.push(new Error("campaign report writer exceeded its queue limit"));
    lifetime.abort();
    return;
  }
  queued++;
  writes = writes
    .then(async () => {
      await report.writeFile(
        JSON.stringify({ schema: 1, campaign, at: Date.now(), event, ...fields }) + "\n",
      );
    })
    .finally(() => queued--);
  void writes.catch((error: unknown) => {
    failures.push(error);
    lifetime.abort();
  });
};
const stop = () => lifetime.abort();
process.once("SIGINT", stop);
process.once("SIGTERM", stop);
const sessions: ReturnType<typeof startReader>[] = [];
const stops: (() => Promise<void>)[] = [];
let complete = false;

function startReader(worker: (typeof readers)[number]) {
  const ready = Promise.withResolvers<void>();
  // only our bundled program is shell-quoted; all job settings travel on stdin.
  const command = `/usr/local/bin/node --input-type=module -e '${code.replaceAll("'", "'\\''")}'`;
  const child = spawn("ssh", [...readerSSH(worker), command], { stdio: ["pipe", "pipe", "pipe"] });
  let ended = false;
  child.stdin.on("error", () => {
    if (!ended) lifetime.abort();
  });
  let heartbeat: ReturnType<typeof setInterval> | undefined;
  let stderrBytes = 0;
  child.stderr.on("data", (bytes: Buffer) => {
    stderrBytes += bytes.length;
    if (stderrBytes > 64 * 1024) lifetime.abort();
  });
  const output = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const observed = (async () => {
    for await (const line of output) {
      if (line.length > 64 * 1024) throw new Error("oversized reader observation");
      const value: unknown = JSON.parse(line);
      const row = z.record(z.string(), z.unknown()).parse(value);
      assert(
        row.reader === worker.id && row.region === worker.region && typeof row.event === "string",
        "reader observation identity mismatch",
      );
      emit("reader", row);
      if (row.event === "ready") ready.resolve();
      if (row.event === "end") {
        ended = row.complete === true && row.passed === true;
        if (!ended) lifetime.abort();
      }
    }
  })();
  void observed.catch((error: unknown) => {
    failures.push(error);
    ready.reject(error);
    lifetime.abort();
  });
  const joined = new Promise<void>((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (status, signal) => {
      void observed.then(() => {
        if (status !== 0 || signal || !ended)
          reject(new Error("reader did not complete its pinned workload"));
        else resolve();
      }, reject);
    });
  });
  void joined.catch((error: unknown) => {
    failures.push(error);
    ready.reject(error);
    lifetime.abort();
  });
  child.stdin.write(JSON.stringify({ config: plan.config, release, reader: worker.id }) + "\n");
  const abort = () => child.stdin.end();
  lifetime.signal.addEventListener("abort", abort, { once: true });
  return {
    ready: ready.promise,
    joined,
    begin: (at: number) => {
      child.stdin.write(JSON.stringify(at) + "\n");
      heartbeat = setInterval(() => {
        if (!ended && !lifetime.signal.aborted && !child.stdin.destroyed)
          child.stdin.write('"heartbeat"\n');
      }, 5_000);
    },
    close: async () => {
      clearInterval(heartbeat);
      lifetime.signal.removeEventListener("abort", abort);
      child.stdin.end();
      const kill = setTimeout(() => child.kill("SIGTERM"), 15_000);
      const force = setTimeout(() => child.kill("SIGKILL"), 20_000);
      try {
        await joined;
      } finally {
        clearTimeout(kill);
        clearTimeout(force);
      }
    },
  };
}

async function health(signal: AbortSignal) {
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(6_000)]);
  const response = await fetch(
    "https://probe.uptime.tnl-dev-deploy-uptime.deploy.oval-walnut.tnl.dev/index.html",
    { signal: deadline, cache: "no-store", redirect: "error" },
  );
  const body = new TextDecoder().decode(await readBytes(response, 1_024, deadline));
  assert(
    response.status === 200 && body.trim() === "tnl-uptime-origin-ok",
    "independent tunnel is unhealthy",
  );
}

async function infrastructure() {
  const file = await open(values["infrastructure-report"] ?? "");
  try {
    const stat = await file.stat();
    const length = Math.min(stat.size, 64 * 1024);
    const buffer = Buffer.alloc(length);
    await file.read(buffer, 0, length, stat.size - length);
    const text = buffer.toString("utf8");
    const end = text.lastIndexOf("\n");
    const start = text.lastIndexOf("\n", end - 1);
    assert(
      end >= 0 && (start >= 0 || stat.size <= length),
      "infrastructure report has no complete bounded sample",
    );
    const sample = campaignInfrastructure(
      JSON.parse(text.slice(start + 1, end)),
      plan.config.serverDigest,
    );
    emit("infrastructure", { sample });
  } finally {
    await file.close();
  }
}

try {
  emit("start", {
    plan: plan.config,
    seconds: plan.seconds,
    arrivals: plan.arrivals,
    readerCodeSHA256: createHash("sha256").update(code).digest("hex"),
    limitations: [
      "attaches to an existing browser fleet; does not enroll, revoke, or stop publishers",
      "HTTP/1.1 readers; not an audience or browser-rendering count",
    ],
  });
  await health(lifetime.signal);
  await infrastructure();
  stops.push(
    periodic(
      15_000,
      async (signal) => {
        try {
          await infrastructure();
        } catch (error) {
          if (!signal.aborted) {
            emit("infrastructure_unavailable", {});
            failures.push(error);
            lifetime.abort();
          }
        }
      },
      (slots) => {
        emit("infrastructure_skipped", { slots });
        lifetime.abort();
      },
    ),
  );
  stops.push(
    periodic(
      5_000,
      async (signal) => {
        try {
          await health(AbortSignal.any([signal, lifetime.signal]));
          emit("health", { ok: true });
        } catch (error) {
          if (!signal.aborted && !lifetime.signal.aborted) {
            emit("health", { ok: false });
            failures.push(error);
            lifetime.abort();
          }
        }
      },
      (slots) => {
        emit("health_skipped", { slots });
        lifetime.abort();
      },
    ),
  );
  for (const reader of readers) {
    lifetime.signal.throwIfAborted();
    sessions.push(startReader(reader));
  }
  await Promise.race([
    Promise.all(sessions.map((session) => session.ready)),
    new Promise<never>((_resolve, reject) => {
      const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(30_000)]);
      signal.addEventListener("abort", () => reject(new Error("reader startup did not complete")), {
        once: true,
      });
    }),
  ]);
  lifetime.signal.throwIfAborted();
  const at = Date.now() + 3_000;
  sessions.forEach((session) => session.begin(at));
  const deadline = setTimeout(stop, plan.seconds * 1_000 + 15_000);
  try {
    await Promise.all(sessions.map((session) => session.joined));
    complete = !lifetime.signal.aborted;
  } finally {
    clearTimeout(deadline);
  }
} catch (error) {
  failures.push(error);
} finally {
  lifetime.abort();
  for (const result of await Promise.allSettled([
    ...sessions.map((session) => session.close()),
    ...stops.map((stop) => stop()),
  ]))
    if (result.status === "rejected" && !failures.includes(result.reason))
      failures.push(result.reason);
  process.off("SIGINT", stop);
  process.off("SIGTERM", stop);
  emit("end", {
    complete: complete && failures.length === 0,
    passed: complete && failures.length === 0,
  });
  try {
    await writes;
  } catch (error) {
    if (!failures.includes(error)) failures.push(error);
  }
  try {
    await report.close();
  } catch (error) {
    failures.push(error);
  }
}
if (!complete || failures.length)
  throw new AggregateError(failures, "regional reader campaign did not complete");
