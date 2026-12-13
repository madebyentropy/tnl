// tolerant diagnostic projection, not tunnel wire validation. callers own trust
// in the source and may apply narrower display limits before projecting facts.
export const NETWORK_PATH_MAX_AGE_MS = 60_000;
export const networkPathRTT = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value) && value > 0;
export const networkPathTimestamp = (value: unknown): value is string =>
  typeof value === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(value) &&
  Number.isFinite(Date.parse(value));
const region = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 63 && /^(?:local|[a-z0-9]+:[a-z0-9-]+)$/.test(value);
const identity = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_.:-]{1,256}$/.test(value);
const ingressRun = (value: unknown): value is string =>
  typeof value === "string" && /^ir_[A-Za-z0-9]{22}$/.test(value);
const revision = (value: unknown): value is string =>
  typeof value === "string" &&
  /^[1-9][0-9]{0,19}$/.test(value) &&
  BigInt(value) <= 18_446_744_073_709_551_615n;
const accessPath = (value: unknown): value is "public" | "connector" =>
  value === "public" || value === "connector";
const delivery = (value: unknown): value is "direct" | "relay" =>
  value === "direct" || value === "relay";
const transport = (value: unknown): value is "quic" | "wss" => value === "quic" || value === "wss";
const slot = (value: unknown): value is 0 | 1 => value === 0 || value === 1;
const object = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? Object.fromEntries(Object.entries(value))
    : undefined;
const hops = ["ingressRelay", "connectorRelay", "relayPublisher"] as const;
const directionFields = {
  delivery,
  observedAt: networkPathTimestamp,
  relayRegion: region,
  slot,
  ingressRelayTransport: transport,
  ingressRelayRTTMs: networkPathRTT,
  ingressRelayRTTObservedAt: networkPathTimestamp,
  connectorRelayTransport: transport,
  connectorRelayRTTMs: networkPathRTT,
  connectorRelayRTTObservedAt: networkPathTimestamp,
  relayPublisherTransport: transport,
  relayPublisherRTTMs: networkPathRTT,
  relayPublisherRTTObservedAt: networkPathTimestamp,
};
const pathFields = {
  accessPath,
  ingressId: identity,
  ingressRunId: ingressRun,
  ingressRegion: region,
  publisherRTTMs: networkPathRTT,
  publisherRTTObservedAt: networkPathTimestamp,
};
type Fields<T> = {
  [K in keyof T]: T[K] extends ((value: unknown) => value is infer V) ? V | null : never;
};
export type NetworkPathDirection = Fields<typeof directionFields>;
export type NetworkPathFacts = Fields<typeof pathFields> & {
  toPublisher: NetworkPathDirection;
  fromPublisher: NetworkPathDirection;
};
function fields<T extends Record<string, (value: unknown) => boolean>>(
  value: unknown,
  validators: T,
): Fields<T> {
  const source = object(value);
  // a malformed optional fact does not erase unrelated measurements.
  return Object.fromEntries(
    Object.entries(validators).map(([key, valid]) => {
      const field = source?.[key];
      return [key, valid(field) ? field : null];
    }),
  ) as Fields<T>;
}
const unknownDirection = (): NetworkPathDirection => fields(undefined, directionFields);
export const unknownNetworkPath = (): NetworkPathFacts => ({
  ...fields(undefined, pathFields),
  toPublisher: unknownDirection(),
  fromPublisher: unknownDirection(),
});

export function freshNetworkPathTime(at: string | null, now = Date.now()) {
  const age = now - Date.parse(at ?? "");
  return age >= 0 && age <= NETWORK_PATH_MAX_AGE_MS;
}

// each direction and RTT expires on its own observation, not on page delivery.
export function freshNetworkPath(path: NetworkPathFacts, now = Date.now()): NetworkPathFacts {
  if (path.accessPath === null) return unknownNetworkPath();
  const direction = (value: NetworkPathDirection): NetworkPathDirection => {
    if (value.delivery === null || !freshNetworkPathTime(value.observedAt, now))
      return unknownDirection();
    if (value.delivery === "direct")
      return { ...unknownDirection(), delivery: "direct", observedAt: value.observedAt };
    const result = { ...value };
    for (const hop of hops) {
      const applicable =
        hop === "relayPublisher" ||
        (hop === "ingressRelay" ? path.accessPath === "public" : path.accessPath === "connector");
      if (!applicable) result[`${hop}Transport`] = null;
      if (
        !applicable ||
        result[`${hop}RTTMs`] === null ||
        !freshNetworkPathTime(result[`${hop}RTTObservedAt`], now)
      ) {
        result[`${hop}RTTMs`] = null;
        result[`${hop}RTTObservedAt`] = null;
      }
    }
    return result;
  };
  const peerRTT =
    path.publisherRTTMs !== null && freshNetworkPathTime(path.publisherRTTObservedAt, now);
  return {
    ...path,
    ingressId: path.accessPath === "public" ? path.ingressId : null,
    ingressRunId: path.accessPath === "public" ? path.ingressRunId : null,
    ingressRegion: path.accessPath === "public" ? path.ingressRegion : null,
    publisherRTTMs: peerRTT ? path.publisherRTTMs : null,
    publisherRTTObservedAt: peerRTT ? path.publisherRTTObservedAt : null,
    toPublisher: direction(path.toPublisher),
    fromPublisher: direction(path.fromPublisher),
  };
}

export function parseNetworkPathFacts(
  value: unknown,
  validRTT = networkPathRTT,
  now = Date.now(),
): NetworkPathFacts | undefined {
  const source = object(value);
  if (!source) return;
  const direction = (value: unknown) =>
    fields(value, {
      ...directionFields,
      ingressRelayRTTMs: validRTT,
      connectorRelayRTTMs: validRTT,
      relayPublisherRTTMs: validRTT,
    });
  return freshNetworkPath(
    {
      ...fields(source, { ...pathFields, publisherRTTMs: validRTT }),
      toPublisher: direction(source.toPublisher),
      fromPublisher: direction(source.fromPublisher),
    },
    now,
  );
}

const snake = (key: string) =>
  key.replace(/RTT/g, "Rtt").replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
const header = (key: string) =>
  snake(key)
    .split("_")
    .map((part) => part[0]?.toUpperCase() + part.slice(1))
    .join("-");
const pathNames = Object.keys(pathFields);
const directionNames = Object.keys(directionFields);
type Read = (name: string) => unknown;

function readNetworkPath(
  read: Read,
  wire: "json" | "header",
  validRTT = networkPathRTT,
  now = Date.now(),
) {
  const name = wire === "json" ? snake : header;
  const readField = (read: Read, key: string) => {
    const value = read(name(key));
    return wire === "header" && key.endsWith("RTTMs") && typeof value === "string"
      ? Number(value)
      : value;
  };
  const direction = (read: Read) => {
    const result = Object.fromEntries(directionNames.map((key) => [key, readField(read, key)]));
    result.observedAt = read(wire === "header" ? "Delivery-Observed-At" : "observed_at");
    const connection = read(name("publisherConnectionId"));
    const assignment = read(
      wire === "header"
        ? "Publisher-Connection-Assignment-Revision"
        : "connection_assignment_revision",
    );
    const rawSlot = read(wire === "header" ? "Publisher-Connection-Slot" : "connection_slot");
    const selectedSlot =
      wire === "header" && (rawSlot === "0" || rawSlot === "1") ? Number(rawSlot) : rawSlot;
    result.slot =
      identity(connection) && revision(assignment) && slot(selectedSlot) ? selectedSlot : null;
    return result;
  };
  return parseNetworkPathFacts(
    {
      ...Object.fromEntries(pathNames.map((key) => [key, readField(read, key)])),
      toPublisher: direction((field) =>
        read(wire === "header" ? `To-Publisher-${field}` : `to_publisher.${field}`),
      ),
      fromPublisher: direction((field) =>
        read(wire === "header" ? `From-Publisher-${field}` : `from_publisher.${field}`),
      ),
    },
    validRTT,
    now,
  );
}

export function parseNetworkPath(value: unknown, now = Date.now()): NetworkPathFacts {
  const source = object(value);
  return (
    readNetworkPath(
      (name) => {
        const [direction, field] = name.split(".");
        return field === undefined ? source?.[name] : object(source?.[direction ?? ""])?.[field];
      },
      "json",
      networkPathRTT,
      now,
    ) ?? unknownNetworkPath()
  );
}

// a structural reader keeps the value owner independent of browser APIs.
export function observeNetworkPath(
  headers: { get(name: string): string | null },
  runID: string,
  validRTT = networkPathRTT,
  now = Date.now(),
): NetworkPathFacts {
  if (!headers.get("Tnl-Visitor-Connection-Id") || headers.get("Tnl-Service-Run-Id") !== runID)
    return unknownNetworkPath();
  return (
    readNetworkPath((name) => headers.get(`Tnl-${name}`), "header", validRTT, now) ??
    unknownNetworkPath()
  );
}
