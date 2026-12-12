import { spawn } from "node:child_process";
import { build } from "esbuild";
import { readerSSH, type LoadWorker } from "../tests/campaign.ts";

export async function campaignProgram(entry: URL) {
  const bundle = await build({
    entryPoints: [entry.pathname],
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node24",
    minify: true,
    write: false,
  });
  const output = bundle.outputFiles[0];
  if (output === undefined) throw new Error("missing campaign worker program");
  return output.text;
}

export function startCampaignProgram(worker: LoadWorker, code: string) {
  // only the bundled program is shell-quoted; job settings travel on stdin.
  const command = `/usr/local/bin/node --input-type=module -e '${code.replaceAll("'", "'\\''")}'`;
  return spawn("ssh", [...readerSSH(worker), command], { stdio: ["pipe", "pipe", "pipe"] });
}
