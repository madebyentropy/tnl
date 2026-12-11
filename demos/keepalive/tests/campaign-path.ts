import * as z from "zod/mini";
import { observePathFacts, type PathDirection, type PathFacts } from "../src/path.ts";
import { navigationObservation } from "../src/path-display.ts";

const regions = [
  "aws:us-east-1",
  "aws:us-west-1",
  "aws:eu-central-1",
  "aws:ap-southeast-1",
] as const;
const region = z.nullable(z.enum(regions));
const transport = z.nullable(z.enum(["quic", "wss"]));
const direction = z.strictObject({
  delivery: z.nullable(z.enum(["direct", "relay"])),
  relayRegion: region,
  ingressRelayTransport: transport,
  connectorRelayTransport: transport,
  relayPublisherTransport: transport,
});
export const campaignPathSchema = z.strictObject({
  source: z.nullable(z.enum(["native_headers", "edge_server_timing"])),
  accessPath: z.nullable(z.enum(["public", "connector"])),
  ingressRegion: region,
  toPublisher: direction,
  fromPublisher: direction,
});
export type CampaignPath = z.infer<typeof campaignPathSchema>;

// portable browser publishers require complete relay evidence in both directions.
export function completeBrowserPath(path: PathFacts) {
  return (
    path.accessPath === "public" &&
    path.ingressRegion !== null &&
    [path.toPublisher, path.fromPublisher].every(
      (direction) =>
        direction.delivery === "relay" &&
        direction.relayRegion !== null &&
        direction.ingressRelayTransport !== null &&
        direction.relayPublisherTransport === "wss",
    )
  );
}
const unknownDirection = () => ({
  delivery: null,
  relayRegion: null,
  ingressRelayTransport: null,
  connectorRelayTransport: null,
  relayPublisherTransport: null,
});
export const unknownCampaignPath = (): CampaignPath => ({
  source: null,
  accessPath: null,
  ingressRegion: null,
  toPublisher: unknownDirection(),
  fromPublisher: unknownDirection(),
});
const observedRegion = (value: string | null | undefined) =>
  regions.find((region) => region === value) ?? null;
const observedDirection = (path: PathDirection) => ({
  delivery: path.delivery,
  relayRegion: observedRegion(path.relayRegion),
  ingressRelayTransport: path.ingressRelayTransport,
  connectorRelayTransport: path.connectorRelayTransport,
  relayPublisherTransport: path.relayPublisherTransport,
});
const observedPath = (path: PathFacts, source: CampaignPath["source"]): CampaignPath => ({
  source,
  accessPath: path.accessPath,
  ingressRegion: observedRegion(path.ingressRegion),
  toPublisher: observedDirection(path.toPublisher),
  fromPublisher: observedDirection(path.fromPublisher),
});

export class CampaignPathObservationError extends Error {
  readonly code = "keepalive.path_observation_failed";
  readonly classification = "unavailable";
  readonly retryable = false;
  constructor(cause: unknown) {
    super("response path metadata could not be observed", { cause });
    this.name = "CampaignPathObservationError";
  }
}

// optional path evidence must not interrupt credential capture or owned cleanup.
export function captureCampaignPath(readHeaders: () => Headers) {
  try {
    return { path: campaignPath(readHeaders()) };
  } catch (cause) {
    return {
      path: unknownCampaignPath(),
      failure: new CampaignPathObservationError(cause),
    };
  }
}

// use the response's path, never the runner's location or a placement preference.
export function campaignPath(headers: Headers): CampaignPath {
  const run = headers.get("Tnl-Service-Run-Id");
  const visitor = headers.get("Tnl-Visitor-Connection-Id");
  if (run && /^srun_[A-Za-z0-9]{22}$/.test(run) && visitor && /^vc_[A-Za-z0-9]{22}$/.test(visitor))
    return observedPath(observePathFacts(headers, run), "native_headers");
  const timing = headers.get("Server-Timing");
  const publicRun = headers.get("X-Keepalive-Run");
  if (!timing || timing.length > 8192 || !publicRun || !/^srun_[A-Za-z0-9]{22}$/.test(publicRun))
    return unknownCampaignPath();
  const entries = [...timing.matchAll(/(?:^|,\s*)keepalive;desc="([^"]+)"(?=\s*(?:,|$))/g)];
  if (entries.length !== 1) return unknownCampaignPath();
  const encoded = entries[0]?.[1];
  if (!encoded) return unknownCampaignPath();
  const observation = navigationObservation([{ name: "keepalive", description: encoded }]);
  return observation ? observedPath(observation.path, "edge_server_timing") : unknownCampaignPath();
}

export function campaignPathTotals() {
  const groups = new Map<string, { workload: string; path: CampaignPath; samples: number }>();
  let samples = 0;
  let westOnly = 0;
  let nonWestObserved = 0;
  let unknown = 0;
  return {
    record(workload: "reader" | "presence" | "verification" | "publisher", path: CampaignPath) {
      samples++;
      const directions = [path.toPublisher, path.fromPublisher];
      if (
        path.accessPath === "public" &&
        path.ingressRegion === "aws:us-west-1" &&
        directions.every(
          (value) =>
            value.delivery === "direct" ||
            (value.delivery === "relay" && value.relayRegion === "aws:us-west-1"),
        )
      )
        westOnly++;
      else if (
        [path.ingressRegion, ...directions.map((value) => value.relayRegion)].some(
          (region) => region !== null && region !== "aws:us-west-1",
        )
      )
        nonWestObserved++;
      else unknown++;
      const key = JSON.stringify({ workload, path });
      const group = groups.get(key) ?? { workload, path, samples: 0 };
      group.samples++;
      groups.set(key, group);
    },
    snapshot: () => ({ samples, westOnly, nonWestObserved, unknown, groups: [...groups.values()] }),
  };
}
