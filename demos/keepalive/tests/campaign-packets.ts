import { isIP } from "node:net";
import * as z from "zod/mini";
import { networkAddressID, publicClientRandomID } from "./connection-diagnostics.ts";

const identifier = z.string().check(z.regex(/^[A-Za-z0-9_-]{1,80}$/));
export const packetCaptureConfig = z.strictObject({
  id: identifier,
  interface: z.string().check(z.regex(/^[A-Za-z0-9_.:-]{1,64}$/)),
  port: z.int().check(z.minimum(1), z.maximum(65535)),
  peers: z
    .array(
      z.strictObject({
        id: identifier,
        address: z.string().check(z.refine((value) => isIP(value) !== 0)),
      }),
    )
    .check(z.minLength(1), z.maxLength(16)),
  seconds: z.int().check(z.minimum(1), z.maximum(1200)),
  maxFlows: z.int().check(z.minimum(1), z.maximum(8192)),
  maxEvents: z.int().check(z.minimum(1), z.maximum(2_000_000)),
});
export type PacketCaptureConfig = z.infer<typeof packetCaptureConfig>;

export class PacketCaptureError extends Error {
  readonly code: string;
  constructor(code: string) {
    super("passive connection observation failed");
    this.name = "PacketCaptureError";
    this.code = code;
  }
}

// pcap bytes stay in a bounded pipe buffer, never a file or report. reject a
// larger snapshot before accepting its packet; the command requests 256 bytes.
export async function* capturePackets(input: AsyncIterable<Uint8Array>) {
  let pending: Buffer = Buffer.alloc(0);
  let little: boolean | undefined;
  let nanos = false;
  let link = 0;
  let snapshot = 0;
  const uint32 = (offset: number) =>
    little ? pending.readUInt32LE(offset) : pending.readUInt32BE(offset);
  for await (const chunk of input) {
    if (chunk.byteLength > 1 << 20) throw new PacketCaptureError("capture.input_chunk_limit");
    pending = Buffer.concat([pending, chunk]);
    if (little === undefined) {
      if (pending.length < 24) continue;
      const magic = pending.subarray(0, 4).toString("hex");
      if (!["d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d"].includes(magic))
        throw new PacketCaptureError("capture.invalid_format");
      little = magic === "d4c3b2a1" || magic === "4d3cb2a1";
      nanos = magic === "4d3cb2a1" || magic === "a1b23c4d";
      const major = little ? pending.readUInt16LE(4) : pending.readUInt16BE(4);
      const minor = little ? pending.readUInt16LE(6) : pending.readUInt16BE(6);
      snapshot = uint32(16);
      if (major !== 2 || minor !== 4 || snapshot > 256 || snapshot < 64)
        throw new PacketCaptureError("capture.invalid_snapshot");
      link = uint32(20);
      if (![0, 1, 101, 113, 276].includes(link))
        throw new PacketCaptureError("capture.unsupported_link");
      pending = pending.subarray(24);
    }
    while (pending.length >= 16) {
      const size = uint32(8);
      if (size > snapshot || size > uint32(12))
        throw new PacketCaptureError("capture.packet_limit");
      const fraction = uint32(4);
      if (fraction >= (nanos ? 1_000_000_000 : 1_000_000))
        throw new PacketCaptureError("capture.invalid_timestamp");
      if (pending.length < 16 + size) break;
      const at = uint32(0) * 1000 + fraction / (nanos ? 1_000_000 : 1000);
      yield { at, link, bytes: pending.subarray(16, 16 + size) };
      pending = pending.subarray(16 + size);
    }
  }
  if (little === undefined || pending.length !== 0)
    throw new PacketCaptureError("capture.truncated_input");
}

function canonicalAddress(value: string) {
  return isIP(value) === 6 ? new URL(`http://[${value}]`).hostname.slice(1, -1) : value;
}

function address(bytes: Buffer) {
  if (bytes.length === 4) return [...bytes].join(".");
  return canonicalAddress(
    Array.from({ length: 8 }, (_, i) => bytes.readUInt16BE(i * 2).toString(16)).join(":"),
  );
}

type Packet = {
  source: string;
  destination: string;
  sourcePort: number;
  destinationPort: number;
  sequence: number;
  acknowledgment: number;
  flags: number;
  timestamp: number | null;
  timestampEcho: number | null;
  payloadBytes: number;
  payload: Buffer;
};

function tcpPacket(frame: Buffer, link: number): Packet | undefined {
  let ip = link === 1 ? 14 : link === 113 ? 16 : link === 276 ? 20 : link === 0 ? 4 : 0;
  if (frame.length < ip + 20) return;
  let ether =
    link === 1
      ? frame.readUInt16BE(12)
      : link === 113
        ? frame.readUInt16BE(14)
        : link === 276
          ? frame.readUInt16BE(0)
          : 0;
  for (let tag = 0; link === 1 && [0x8100, 0x88a8].includes(ether) && tag < 2; tag++) {
    if (frame.length < ip + 4) return;
    ether = frame.readUInt16BE(ip + 2);
    ip += 4;
  }
  const version = frame.readUInt8(ip) >>> 4;
  if (ether !== 0 && ether !== (version === 4 ? 0x0800 : 0x86dd)) return;
  let tcp: number;
  let end: number;
  let source: string;
  let destination: string;
  if (version === 4) {
    const header = (frame.readUInt8(ip) & 15) * 4;
    if (
      header < 20 ||
      frame.length < ip + header ||
      frame[ip + 9] !== 6 ||
      (frame.readUInt16BE(ip + 6) & 0x3fff) !== 0
    )
      return;
    tcp = ip + header;
    end = ip + frame.readUInt16BE(ip + 2);
    source = address(frame.subarray(ip + 12, ip + 16));
    destination = address(frame.subarray(ip + 16, ip + 20));
  } else if (version === 6) {
    // extension headers remain an explicit observation gap, not guessed offsets.
    if (frame.length < ip + 40 || frame[ip + 6] !== 6) return;
    tcp = ip + 40;
    end = tcp + frame.readUInt16BE(ip + 4);
    source = address(frame.subarray(ip + 8, ip + 24));
    destination = address(frame.subarray(ip + 24, ip + 40));
  } else return;
  if (frame.length < tcp + 20) return;
  const header = (frame.readUInt8(tcp + 12) >>> 4) * 4;
  if (header < 20 || end < tcp + header || frame.length < tcp + header) return;
  let timestamp: number | null = null;
  let timestampEcho: number | null = null;
  for (let cursor = tcp + 20; cursor < tcp + header;) {
    const kind = frame.readUInt8(cursor);
    if (kind === 0) break;
    if (kind === 1) {
      cursor++;
      continue;
    }
    const size = frame[cursor + 1];
    if (size === undefined || size < 2 || cursor + size > tcp + header) return;
    if (kind === 8 && size === 10) {
      timestamp = frame.readUInt32BE(cursor + 2);
      timestampEcho = frame.readUInt32BE(cursor + 6);
    }
    cursor += size;
  }
  return {
    source,
    destination,
    sourcePort: frame.readUInt16BE(tcp),
    destinationPort: frame.readUInt16BE(tcp + 2),
    sequence: frame.readUInt32BE(tcp + 4),
    acknowledgment: frame.readUInt32BE(tcp + 8),
    flags: frame.readUInt8(tcp + 13),
    timestamp,
    timestampEcho,
    payloadBytes: end - tcp - header,
    payload: frame.subarray(tcp + header, Math.min(end, frame.length)),
  };
}

// only the first public handshake bytes are needed, including fragmented TLS
// records. encrypted Finished/application records are never reassembled.
export function packetClientHelloID(prefix: Uint8Array) {
  const bytes = Buffer.from(prefix.buffer, prefix.byteOffset, prefix.byteLength);
  const handshake = Buffer.alloc(38);
  let count = 0;
  let cursor = 0;
  for (let record = 0; record < 8; record++) {
    if (cursor + 5 > bytes.length) return undefined;
    const size = bytes.readUInt16BE(cursor + 3);
    if (bytes[cursor] !== 22 || bytes[cursor + 1] !== 3 || size > 16384) return undefined;
    cursor += 5;
    const available = Math.min(size, bytes.length - cursor, handshake.length - count);
    bytes.copy(handshake, count, cursor, cursor + available);
    count += available;
    if (count >= 4 && (handshake[0] !== 1 || handshake.readUIntBE(1, 3) < 34)) return undefined;
    if (count === handshake.length) return publicClientRandomID(handshake.subarray(6, 38));
    if (available < size) return undefined;
    cursor += size;
  }
  return undefined;
}

type Flow = {
  at: number;
  sequence: number | undefined;
  prefix: Uint8Array;
  received: Uint8Array;
  contiguous: number;
  finished: boolean;
  events: number;
  packets: number;
};

export class PacketWitness {
  readonly config: PacketCaptureConfig;
  readonly counters = {
    packets: 0,
    ignoredOrUnsupported: 0,
    flowsWithoutSyn: 0,
    capacityGaps: 0,
    expiredFlows: 0,
    conflictingBytes: 0,
    suppressedEvents: 0,
    clientHellos: 0,
  };
  readonly #flows = new Map<string, Flow>();
  readonly #peers: Map<string, string>;
  #expireAt = -Infinity;
  constructor(config: PacketCaptureConfig) {
    this.config = config;
    this.#peers = new Map(config.peers.map((peer) => [canonicalAddress(peer.address), peer.id]));
    if (this.#peers.size !== config.peers.length)
      throw new PacketCaptureError("capture.duplicate_peer");
  }
  packet(bytes: Buffer, link: number, at: number): object[] {
    this.counters.packets++;
    const packet = tcpPacket(bytes, link);
    if (!packet) {
      this.counters.ignoredOrUnsupported++;
      return [];
    }
    const peer = this.#peers.get(packet.source) ?? this.#peers.get(packet.destination);
    const upload = packet.destinationPort === this.config.port;
    if (peer === undefined || (!upload && packet.sourcePort !== this.config.port)) {
      this.counters.ignoredOrUnsupported++;
      return [];
    }
    if (at >= this.#expireAt) {
      this.#expireAt = at + 1000;
      for (const [key, flow] of this.#flows)
        if (at - flow.at > 30_000) {
          flow.prefix.fill(0);
          this.#flows.delete(key);
          this.counters.expiredFlows++;
        }
    }
    const client = upload ? packet.source : packet.destination;
    const server = upload ? packet.destination : packet.source;
    const clientPort = upload ? packet.sourcePort : packet.destinationPort;
    const serverPort = upload ? packet.destinationPort : packet.sourcePort;
    const key = `${client}/${clientPort}/${server}/${serverPort}`;
    let flow = this.#flows.get(key);
    const syn = upload && (packet.flags & 0x12) === 0x02;
    const reused = syn && flow?.sequence !== undefined && flow.sequence !== packet.sequence;
    const previousSequence = reused ? flow?.sequence : undefined;
    const starts = syn && (flow?.sequence === undefined || reused);
    if (starts) flow?.prefix.fill(0);
    if (!flow || starts) {
      if (!flow && this.#flows.size >= this.config.maxFlows) {
        this.counters.capacityGaps++;
        return [];
      }
      flow = {
        at,
        sequence: syn ? packet.sequence : undefined,
        prefix: new Uint8Array(96),
        received: new Uint8Array(96),
        contiguous: 0,
        finished: false,
        events: 0,
        packets: 0,
      };
      this.#flows.set(key, flow);
      if (!syn) this.counters.flowsWithoutSyn++;
    }
    flow.at = Math.max(flow.at, at);
    const base = {
      at,
      observerID: this.config.id,
      peerID: peer,
      clientPort,
      serverPort,
      direction: upload ? "to_server" : "to_client",
      sequence: packet.sequence,
      acknowledgment: packet.acknowledgment,
      timestamp: packet.timestamp,
      timestampEcho: packet.timestampEcho,
      wirePayloadBytes: packet.payloadBytes,
      capturedPayloadBytes: packet.payload.length,
      observedSyn: flow.sequence !== undefined,
    };
    const events: object[] = [];
    // keep early ACKs too: a challenge ACK can distinguish stale TCP state from
    // silence. later ordinary data/ACK packets are deliberately not reported.
    if (flow.packets++ < 8 || (packet.flags & 0x07) !== 0 || reused) {
      if (flow.events++ < 32)
        events.push({
          event: "tcp_packet",
          ...base,
          flags: packet.flags,
          ...(reused ? { previousSynSequence: previousSequence } : {}),
        });
      else this.counters.suppressedEvents++;
    }
    if (upload && flow.sequence !== undefined && !flow.finished && packet.payload.length) {
      const offset = (packet.sequence - ((flow.sequence + 1) >>> 0)) >>> 0;
      for (let i = 0; i < packet.payload.length && offset + i < flow.prefix.length; i++) {
        const position = offset + i;
        if (flow.received[position] && flow.prefix[position] !== packet.payload[i]) {
          this.counters.conflictingBytes++;
          flow.finished = true;
          break;
        }
        flow.prefix[position] = packet.payload.readUInt8(i);
        flow.received[position] = 1;
      }
      while (flow.contiguous < flow.prefix.length && flow.received[flow.contiguous])
        flow.contiguous++;
      const id = packetClientHelloID(flow.prefix.subarray(0, flow.contiguous));
      if (!flow.finished && id !== undefined) {
        flow.finished = true;
        this.counters.clientHellos++;
        events.push({
          event: "tcp_client_hello",
          ...base,
          clientHelloID: id,
          serverAddressID: networkAddressID(server),
        });
      }
      if (
        flow.finished ||
        flow.contiguous === flow.prefix.length ||
        (flow.contiguous > 0 && flow.prefix[0] !== 22)
      ) {
        flow.finished = true;
        flow.prefix.fill(0);
      }
    }
    return events;
  }
  close() {
    for (const flow of this.#flows.values()) flow.prefix.fill(0);
    const flows = this.#flows.size;
    this.#flows.clear();
    return { ...this.counters, flows, termination: "observer_closed" };
  }
}
