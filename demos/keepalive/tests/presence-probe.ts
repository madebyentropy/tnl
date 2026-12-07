import { presenceSummary } from "../src/peers/audience.ts";
import { parseHost, sameRun, type Host } from "../src/peers/host.ts";
import { heartbeatSchema, PRESENCE_PATH } from "../src/peers/presence.ts";
import { readJSON } from "../src/release.ts";
import type { ArrivalResult } from "./arrivals.ts";
import { networkFailure } from "./connection-diagnostics.ts";

// one scheduled request, with the campaign's bounded fetch owner. no retry or
// reassignment: the caller can acknowledge this lease only after an exact reply.
export async function probePresence(
  host: Host,
  tab: string,
  releaseID: string,
  origin: string,
  signal: AbortSignal,
  get: typeof fetch,
): Promise<ArrivalResult> {
  if (!parseHost(host)) throw new Error("invalid presence target");
  const body = JSON.stringify(heartbeatSchema.parse({ tab, releaseID }));
  const target = new URL(PRESENCE_PATH, host.origin).href;
  let stage = "fetch";
  let status: number | undefined;
  try {
    const response = await get(target, {
      method: "POST",
      headers: { Origin: origin, "Content-Type": "application/json" },
      body,
      signal,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
    });
    stage = "status";
    status = response.status;
    if (status !== 200) {
      await response.body?.cancel();
      throw new Error("presence rejected");
    }
    stage = "decode";
    const decoded: unknown = await readJSON(response, 4_096, signal);
    stage = "validate";
    const reply = presenceSummary.safeParse(decoded);
    if (!reply.success) throw new Error("invalid presence reply");
    stage = "run";
    if (!sameRun(host, reply.data.host)) throw new Error("presence run changed");
    return { ok: true, reason: "synthetic protocol lease" };
  } catch (error) {
    return {
      ok: false,
      reason: `presence.${stage}_failed`,
      request: { target, runID: host.runID, stage, ...(status === undefined ? {} : { status }) },
      causes: networkFailure(error),
    };
  }
}
