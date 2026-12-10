import { spawn } from "node:child_process";
import { readFile, stat } from "node:fs/promises";
import { parseArgs } from "node:util";
import {
  capturePackets,
  PacketCaptureError,
  packetCaptureConfig,
  PacketWitness,
} from "../tests/campaign-packets.ts";

const { values } = parseArgs({
  options: {
    config: { type: "string" },
    "approve-passive-capture": { type: "boolean" },
  },
});
if (!values.config || !values["approve-passive-capture"] || process.platform !== "linux")
  throw new PacketCaptureError("capture.approval_or_platform_required");
const info = await stat(values.config);
if (!info.isFile() || info.size > 8192) throw new PacketCaptureError("capture.config_limit");
const config = packetCaptureConfig.parse(JSON.parse(await readFile(values.config, "utf8")));
const witness = new PacketWitness(config);
if (process.getuid?.() === 0) {
  // tcpdump normally drops to another uid. root without CAP_KILL cannot enforce
  // this child's deadline afterward, so reject that container before spawning it.
  const status = await readFile("/proc/self/status", "utf8");
  const effective = /^CapEff:\s*([a-f0-9]+)$/im.exec(status)?.[1];
  if (effective === undefined || (BigInt(`0x${effective}`) & (1n << 5n)) === 0n)
    throw new PacketCaptureError("capture.supervision_permission_required");
}
const filter = `tcp port ${config.port} and (${config.peers
  .map((peer) => `host ${peer.address}`)
  .join(" or ")})`;
const child = spawn(
  "tcpdump",
  ["-i", config.interface, "-p", "-nn", "-s", "256", "-U", "-w", "-", filter],
  { stdio: ["ignore", "pipe", "pipe"] },
);
let reason = "capture_ended";
let stopping = false;
let forcedKill = false;
let processError = false;
let stderr = "";
let events = 0;
let outputFailed = false;
let ready = false;
let killTimer: ReturnType<typeof setTimeout> | undefined;
const stop = (why: string) => {
  if (stopping) return;
  stopping = true;
  reason = why;
  child.kill("SIGINT");
  killTimer = setTimeout(() => {
    forcedKill = true;
    child.kill("SIGKILL");
  }, 3000);
};
const interrupted = () => stop("requested_stop");
process.once("SIGINT", interrupted);
process.once("SIGTERM", interrupted);
const outputError = () => {
  outputFailed = true;
  process.exitCode = 1;
  stop("capture.output_failed");
  process.stdout.destroy();
};
process.stdout.on("error", outputError);
child.stderr.on("data", (bytes: Buffer) => {
  // tcpdump sends only pcap to stdout. retain a bounded stderr tail in memory
  // for its numeric drop totals; never copy its text or filter into the report.
  stderr = (stderr + bytes.toString("utf8")).slice(-16384);
  if (!ready && !stopping && stderr.includes("listening on")) {
    ready = true;
    void emit({ event: "capture_ready", at: Date.now(), observerID: config.id }).catch(outputError);
  }
});
const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
  child.on("error", () => {
    processError = true;
  });
  child.once("close", (code, signal) => resolve({ code, signal }));
});
const deadline = setTimeout(() => stop("deadline"), config.seconds * 1000);
async function emit(fields: object) {
  if (outputFailed) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      timer = setTimeout(() => reject(new PacketCaptureError("capture.output_failed")), 3000);
      process.stdout.write(JSON.stringify(fields) + "\n", (error) => {
        if (error) reject(error);
        else resolve();
      });
    });
  } catch {
    outputError();
    throw new PacketCaptureError("capture.output_failed");
  } finally {
    clearTimeout(timer);
  }
}
let failed = false;
try {
  await emit({
    event: "capture_start",
    at: Date.now(),
    observerID: config.id,
    interface: config.interface,
    peers: config.peers.map((peer) => peer.id),
    port: config.port,
    seconds: config.seconds,
    snapshotBytes: 256,
    maxFlows: config.maxFlows,
    prefixBytesPerFlow: 96,
    flowIdleMs: 30_000,
    maxEvents: config.maxEvents,
    earlyPacketsPerFlow: 8,
    maxPacketEventsPerFlow: 32,
  });
  for await (const packet of capturePackets(child.stdout)) {
    for (const event of witness.packet(packet.bytes, packet.link, packet.at)) {
      if (events >= config.maxEvents) {
        stop("capture.event_limit");
        break;
      }
      events++;
      await emit(event);
      if (events === config.maxEvents) {
        stop("capture.event_limit");
        break;
      }
    }
  }
} catch (cause) {
  failed = true;
  stop(cause instanceof PacketCaptureError ? cause.code : "capture.observation_failed");
} finally {
  clearTimeout(deadline);
  const unexpectedlyEnded = !stopping;
  stop(failed ? "capture.observation_failed" : "capture_ended");
  const result = await exited;
  clearTimeout(killTimer);
  process.off("SIGINT", interrupted);
  process.off("SIGTERM", interrupted);
  const total = (pattern: RegExp) => {
    const match = pattern.exec(stderr)?.[1];
    return match === undefined ? null : Number(match);
  };
  const droppedByKernel = total(/(\d+) packets dropped by kernel/);
  const counters = witness.close();
  const incomplete =
    failed ||
    outputFailed ||
    unexpectedlyEnded ||
    !ready ||
    processError ||
    forcedKill ||
    result.code !== 0 ||
    droppedByKernel === null ||
    droppedByKernel > 0 ||
    counters.capacityGaps > 0 ||
    counters.conflictingBytes > 0 ||
    counters.suppressedEvents > 0 ||
    counters.ignoredOrUnsupported > 0 ||
    counters.flowsWithoutSyn > 0 ||
    reason === "capture.event_limit";
  try {
    await emit({
      event: "capture_end",
      at: Date.now(),
      observerID: config.id,
      reason,
      events,
      incomplete,
      processError,
      forcedKill,
      unexpectedlyEnded,
      ready,
      ...result,
      ...counters,
      captured: total(/(\d+) packets captured/),
      receivedByFilter: total(/(\d+) packets received by filter/),
      droppedByKernel,
    });
  } finally {
    process.stdout.off("error", outputError);
  }
  if (incomplete) process.exitCode = 1;
}
