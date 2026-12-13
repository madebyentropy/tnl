import { releaseIDSchema, runIDSchema } from "./peers/host.ts";
import {
  NETWORK_PATH_MAX_AGE_MS,
  freshNetworkPath,
  freshNetworkPathTime,
  networkPathRTT,
  networkPathTimestamp,
  observeNetworkPath,
  parseNetworkPathFacts,
  type NetworkPathDirection,
  type NetworkPathFacts,
} from "../../../internal/observability/network_path.ts";

export const PATH_CHECK = "/__keepalive/path";
export const PATH_BYTES = 4_096;
export const PATH_MAX_AGE_MS = NETWORK_PATH_MAX_AGE_MS;
export const INGRESS_MAX_AGE_MS = 15_000;
export const validPathChallenge = (value: unknown): value is string =>
  typeof value === "string" &&
  /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);
// keepalive's display cap is not a limit on native HTTP diagnostics.
export const pathRTT = (value: unknown): value is number =>
  networkPathRTT(value) && value <= 60_000;
export const pathTimestamp = networkPathTimestamp;
export type PathDirection = NetworkPathDirection;
export type PathFacts = NetworkPathFacts;
export const freshPathTime = freshNetworkPathTime;
export const freshPathFacts = freshNetworkPath;
export const parsePathFacts = (value: unknown) => parseNetworkPathFacts(value, pathRTT);
export type PathObservation = PathFacts & {
  schema: 1;
  challenge: string;
  releaseID: string;
  runID: string;
};

export function parsePathObservation(value: unknown): PathObservation | undefined {
  const p =
    typeof value === "object" && value !== null && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value))
      : undefined;
  const path = parsePathFacts(value);
  if (
    !p ||
    !path ||
    p.schema !== 1 ||
    !validPathChallenge(p.challenge) ||
    typeof p.releaseID !== "string" ||
    !releaseIDSchema.safeParse(p.releaseID).success ||
    typeof p.runID !== "string" ||
    !runIDSchema.safeParse(p.runID).success
  )
    return;
  return { schema: 1, challenge: p.challenge, releaseID: p.releaseID, runID: p.runID, ...path };
}

export type PathResult = {
  path: PathObservation;
  host: string;
  edge: string | null;
  attempts: number;
  elapsedMs: number;
};
export function parsePathResult(value: unknown): PathResult | undefined {
  if (typeof value !== "object" || value === null) return;
  const p: Record<string, unknown> = Object.fromEntries(Object.entries(value));
  const path = parsePathObservation(p.path);
  if (
    !path ||
    typeof p.host !== "string" ||
    p.host.length > 253 ||
    !/^[a-z0-9.-]+$/.test(p.host) ||
    !(p.edge === null || (typeof p.edge === "string" && /^[A-Z]{3}$/.test(p.edge))) ||
    typeof p.attempts !== "number" ||
    !Number.isInteger(p.attempts) ||
    p.attempts < 1 ||
    p.attempts > 3 ||
    typeof p.elapsedMs !== "number" ||
    !Number.isFinite(p.elapsedMs) ||
    p.elapsedMs < 0 ||
    p.elapsedMs > 60_000
  )
    return;
  return { path, host: p.host, edge: p.edge, attempts: p.attempts, elapsedMs: p.elapsedMs };
}

// tnl replaces these fields on requests and responses. never invent a region
// from the reader, publisher hostname, or placement preference.
export function observePathFacts(headers: Headers, runID: string): PathFacts {
  return observeNetworkPath(headers, runID, pathRTT);
}

export function observePath(
  headers: Headers,
  releaseID: string,
  runID: string,
  challenge: string,
): PathObservation {
  return { schema: 1, challenge, releaseID, runID, ...observePathFacts(headers, runID) };
}
