import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { expect, test } from "vitest";

const execute = promisify(execFile);
const releaseID = "a".repeat(64);
const requestID = "2a0b1fea-6cc2-4812-a73f-2334252cd7b4";
const final = {
  event: "keepalive_read",
  releaseID,
  requestID,
  path: "/app.js",
  status: 503,
  attempts: [],
};
const observer = new URL("../scripts/observe-worker-evidence.ts", import.meta.url).pathname;
const reconcile = new URL("../scripts/reconcile-worker-evidence.ts", import.meta.url).pathname;

test("maintained collector sanitizes before output and reconciles without network access", async () => {
  const dir = await mkdtemp(join(tmpdir(), "keepalive-worker-evidence-"));
  try {
    const manifest = join(dir, "release.json");
    const campaign = join(dir, "campaign.ndjson");
    const tail = join(dir, "worker.ndjson");
    const report = join(dir, "report.json");
    await writeFile(manifest, JSON.stringify({ id: releaseID, assets: [{ path: "/app.js" }] }));
    await writeFile(
      campaign,
      JSON.stringify({ event: "reader_transfer", requestID, path: "/app.js" }) + "\n",
    );
    await writeFile(
      join(dir, "wrangler"),
      `#!/usr/bin/env node
console.log(JSON.stringify({request:{headers:{Authorization:"private-secret"}},logs:[{message:[${JSON.stringify(final)}]}]},null,2));
console.error("Warning: logs sampled; private hostname");
`,
      { mode: 0o700 },
    );
    const observed = await execute(
      process.execPath,
      [observer, "--manifest", manifest, "--script", "fixture", "--seconds", "1"],
      {
        env: { ...process.env, PATH: `${dir}:${process.env.PATH ?? ""}` },
        timeout: 10_000,
      },
    );
    expect(observed.stderr).toBe("");
    expect(observed.stdout).not.toMatch(/private|Authorization|hostname/);
    await writeFile(tail, observed.stdout);
    await execute(
      process.execPath,
      [
        reconcile,
        "--manifest",
        manifest,
        "--campaign",
        campaign,
        "--tail",
        tail,
        "--report",
        report,
      ],
      { timeout: 10_000 },
    );
    const result: unknown = JSON.parse(await readFile(report, "utf8"));
    expect(result).toMatchObject({
      measuredComplete: true,
      matchedFinals: 1,
      measuredHTTPErrorFinals: 1,
      sourceSummaryReceived: true,
      warnings: { sampling_notice: 1 },
      terminations: { exited: 1 },
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}, 15_000);

test("denied tail access stops the existing child without retries or raw error output", async () => {
  const dir = await mkdtemp(join(tmpdir(), "keepalive-worker-denied-"));
  try {
    const manifest = join(dir, "release.json");
    await writeFile(manifest, JSON.stringify({ id: releaseID, assets: [{ path: "/app.js" }] }));
    await writeFile(
      join(dir, "wrangler"),
      `#!/usr/bin/env node
console.error("HTTP 403 Forbidden private-token");
setInterval(()=>{},1000);
`,
      { mode: 0o700 },
    );
    await expect(
      execute(
        process.execPath,
        [observer, "--manifest", manifest, "--script", "fixture", "--seconds", "10"],
        {
          env: { ...process.env, PATH: `${dir}:${process.env.PATH ?? ""}` },
          timeout: 10_000,
        },
      ),
    ).rejects.toMatchObject({
      code: 1,
      stderr: "",
      stdout: expect.stringContaining('"authentication_denied":1'),
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}, 15_000);
