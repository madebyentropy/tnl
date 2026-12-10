import * as z from "zod/mini";

const regions = [
  "aws:us-east-1",
  "aws:us-west-1",
  "aws:eu-central-1",
  "aws:ap-southeast-1",
] as const;
const region = z.nullable(z.enum(regions));
const transport = z.nullable(z.enum(["quic", "wss"]));
export const campaignPathSchema = z.strictObject({
  source: z.nullable(z.enum(["native_headers", "edge_server_timing"])),
  ingressRegion: region,
  relayRegion: region,
  ingressRelayTransport: transport,
  publisherTransport: transport,
});
export type CampaignPath = z.infer<typeof campaignPathSchema>;
export const unknownCampaignPath = (): CampaignPath => ({
  source: null,
  ingressRegion: null,
  relayRegion: null,
  ingressRelayTransport: null,
  publisherTransport: null,
});
const observedRegion = (value: string | null | undefined) =>
  regions.find((region) => region === value) ?? null;
const observedTransport = (value: string | null | undefined) =>
  value === "quic" || value === "wss" ? value : null;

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
    return {
      source: "native_headers",
      ingressRegion: observedRegion(headers.get("Tnl-Ingress-Region")),
      relayRegion: observedRegion(headers.get("Tnl-Relay-Region")),
      ingressRelayTransport: observedTransport(headers.get("Tnl-Ingress-Relay-Transport")),
      publisherTransport: observedTransport(headers.get("Tnl-Publisher-Transport")),
    };
  const timing = headers.get("Server-Timing");
  const publicRun = headers.get("X-Keepalive-Run");
  if (!timing || timing.length > 8192 || !publicRun || !/^srun_[A-Za-z0-9]{22}$/.test(publicRun))
    return unknownCampaignPath();
  const entries = [...timing.matchAll(/(?:^|,\s*)keepalive;desc="([^"]+)"(?=\s*(?:,|$))/g)];
  if (entries.length !== 1) return unknownCampaignPath();
  const encoded = entries[0]?.[1];
  if (!encoded) return unknownCampaignPath();
  let diagram: string;
  try {
    diagram = decodeURIComponent(encoded);
  } catch {
    return unknownCampaignPath();
  }
  if (diagram.length > 4096) return unknownCampaignPath();
  const lines = diagram.split("\n");
  if (
    lines.length !== 13 ||
    lines[0] !== "you" ||
    lines[5] !== " v" ||
    lines[8] !== " v" ||
    lines[11] !== " v"
  )
    return unknownCampaignPath();
  return {
    source: "edge_server_timing",
    ingressRegion: observedRegion(/^ingress \(([^()]+)\)$/.exec(lines[6] ?? "")?.[1]),
    relayRegion: observedRegion(/^relay \(([^()]+)\)$/.exec(lines[9] ?? "")?.[1]),
    ingressRelayTransport: observedTransport(/^ \| (quic|wss) · RTT /.exec(lines[7] ?? "")?.[1]),
    publisherTransport: observedTransport(/^ \| (quic|wss) · RTT /.exec(lines[10] ?? "")?.[1]),
  };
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
      if (path.ingressRegion === "aws:us-west-1" && path.relayRegion === "aws:us-west-1")
        westOnly++;
      else if (
        [path.ingressRegion, path.relayRegion].some(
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
