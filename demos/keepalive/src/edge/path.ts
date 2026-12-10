import type { IngressMeasurement, IngressOptions } from "@madebyentropy/tnl";
import type { PathObservation } from "../path.ts";

export function edgeRayID(request: Request): string | null {
  const ray = request.headers.get("CF-Ray");
  return ray !== null && /^[a-f0-9]{16}(?:-[A-Z]{3})?$/.test(ray) ? ray : null;
}

// the worker's own colo metadata survives requests without a CF-Ray suffix.
export function edgeColo(request: Request): string | null {
  const cf: unknown = "cf" in request ? request.cf : undefined;
  const colo = typeof cf === "object" && cf !== null && "colo" in cf ? cf.colo : undefined;
  if (typeof colo === "string" && /^[A-Z]{3}$/.test(colo)) return colo;
  const rayColo = request.headers.get("CF-Ray")?.split("-").at(-1);
  return rayColo !== undefined && /^[A-Z]{3}$/.test(rayColo) ? rayColo : null;
}

// use the incoming connection's own transport estimate, not a timed publisher
// fetch: that fetch also includes ingress, relay, and publisher work.
export function clientRTT(request: Request): number | null {
  const cf: unknown = "cf" in request ? request.cf : undefined;
  if (typeof cf !== "object" || cf === null || !("httpProtocol" in cf)) return null;
  let value: unknown;
  if (cf.httpProtocol === "HTTP/3") {
    value = "clientQuicRtt" in cf ? cf.clientQuicRtt : undefined;
  } else if (
    cf.httpProtocol === "HTTP/1.0" ||
    cf.httpProtocol === "HTTP/1.1" ||
    cf.httpProtocol === "HTTP/2"
  ) {
    value = "clientTcpRtt" in cf ? cf.clientTcpRtt : undefined;
  }
  return typeof value === "number" && Number.isFinite(value) && value > 0 && value <= 60_000
    ? value
    : null;
}
export type MeasureIngress = (options: IngressOptions) => Promise<IngressMeasurement>;
const freshMs = 15_000;

export function matchingIngressRTT(
  path: PathObservation,
  measurement: IngressMeasurement | undefined,
  now = Date.now(),
): number | null {
  const at = Date.parse(measurement?.measuredAt ?? "");
  return measurement !== undefined &&
    path.ingressId === measurement.ingressId &&
    path.ingressRunId === measurement.ingressRunId &&
    at <= now + 5_000 &&
    at > now - freshMs
    ? measurement.rttMs
    : null;
}

// share completed observations only. a request owns and joins its own probe;
// overlapping navigations use the previous sample or show unknown.
export function ingressObserver(measure: MeasureIngress | undefined) {
  let cached: IngressMeasurement | undefined;
  let busy = false;
  let retryAt = 0;
  return async (parent: AbortSignal): Promise<IngressMeasurement | undefined> => {
    const now = Date.now();
    if (measure === undefined || busy || now < retryAt) return cached;
    if (cached !== undefined && Date.parse(cached.measuredAt) > now - freshMs) return cached;
    busy = true;
    retryAt = now + 5_000;
    try {
      cached = await measure({ signal: AbortSignal.any([parent, AbortSignal.timeout(2_000)]) });
      return cached;
    } catch {
      return undefined;
    } finally {
      busy = false;
    }
  };
}
