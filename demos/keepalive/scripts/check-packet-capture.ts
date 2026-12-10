import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { build } from "esbuild";

const run = promisify(execFile);
const fixture = new URL("../tests/testdata/tcp-capture.Dockerfile", import.meta.url).pathname;
const image = `tnl-keepalive-packet-check:${createHash("sha256")
  .update(await readFile(fixture))
  .digest("hex")
  .slice(0, 16)}`;
const directory = await mkdtemp(path.join(tmpdir(), "keepalive-packet-check-"));
const name = `tnl-keepalive-packet-check-${randomUUID()}`;
try {
  for (const [entry, output] of [
    ["./capture-connections.ts", "capture.mjs"],
    ["../tests/packet-capture-loopback.ts", "check.mjs"],
  ]) {
    if (!entry || !output) throw new Error("capture fixture entry missing");
    await build({
      entryPoints: [new URL(entry, import.meta.url).pathname],
      outfile: path.join(directory, output),
      bundle: true,
      platform: "node",
      format: "esm",
      target: "node24",
    });
  }
  await run("docker", ["build", "--tag", image, "--file", fixture, directory], {
    timeout: 180_000,
    maxBuffer: 4 << 20,
  });
  const result = await run(
    "docker",
    [
      "run",
      "--rm",
      "--name",
      name,
      "--network",
      "none",
      "--read-only",
      "--cap-drop",
      "ALL",
      "--cap-add",
      "NET_RAW",
      "--cap-add",
      "SETUID",
      "--cap-add",
      "SETGID",
      "--cap-add",
      "KILL",
      "--memory",
      "256m",
      "--cpus",
      "1",
      "--pids-limit",
      "64",
      "--tmpfs",
      "/tmp:rw,noexec,nosuid,size=8m",
      "--mount",
      `type=bind,source=${directory},target=/evidence,readonly`,
      image,
      "node",
      "/evidence/check.mjs",
      "/evidence/capture.mjs",
    ],
    { timeout: 30_000, maxBuffer: 1 << 20 },
  );
  process.stdout.write(result.stdout);
} finally {
  await run("docker", ["rm", "--force", name], { timeout: 10_000 }).catch(() => {});
  await rm(directory, { recursive: true, force: true });
}
