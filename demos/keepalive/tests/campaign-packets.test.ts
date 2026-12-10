import { createHash } from "node:crypto";
import { expect, test } from "vitest";
import {
  capturePackets,
  packetCaptureConfig,
  packetClientHelloID,
  PacketWitness,
} from "./campaign-packets.ts";
import { clientHelloID } from "./campaign-connection.ts";

const random = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const hello = Buffer.concat([Buffer.from([1, 0, 0, 34, 3, 3]), random]);
const record = (payload: Buffer) =>
  Buffer.concat([Buffer.from([22, 3, 1, payload.length >>> 8, payload.length & 255]), payload]);
const config = () =>
  packetCaptureConfig.parse({
    id: "runner-a",
    interface: "any",
    port: 443,
    peers: [{ id: "accelerator-a", address: "192.0.2.1" }],
    seconds: 20,
    maxFlows: 2,
    maxEvents: 100,
  });
function frame(sequence: number, payload = Buffer.alloc(0), flags = 0x18, clientPort = 40000) {
  const bytes = Buffer.alloc(14 + 20 + 32 + payload.length);
  bytes.writeUInt16BE(0x0800, 12);
  bytes[14] = 0x45;
  bytes.writeUInt16BE(bytes.length - 14, 16);
  bytes[23] = 6;
  bytes.set([198, 51, 100, 1], 26);
  bytes.set([192, 0, 2, 1], 30);
  bytes.writeUInt16BE(clientPort, 34);
  bytes.writeUInt16BE(443, 36);
  bytes.writeUInt32BE(sequence >>> 0, 38);
  bytes.writeUInt32BE(17, 42);
  bytes[46] = 0x80;
  bytes[47] = flags;
  bytes.set([1, 1, 8, 10], 54);
  bytes.writeUInt32BE(111, 58);
  bytes.writeUInt32BE(99, 62);
  bytes.set(payload, 66);
  return bytes;
}
function pcap(packets: Buffer[], little = true, nanos = false, link = 1) {
  const header = Buffer.alloc(24);
  const put = (bytes: Buffer, value: number, at: number) =>
    little ? bytes.writeUInt32LE(value, at) : bytes.writeUInt32BE(value, at);
  put(header, nanos ? 0xa1b23c4d : 0xa1b2c3d4, 0);
  if (little) {
    header.writeUInt16LE(2, 4);
    header.writeUInt16LE(4, 6);
  } else {
    header.writeUInt16BE(2, 4);
    header.writeUInt16BE(4, 6);
  }
  put(header, 256, 16);
  put(header, link, 20);
  return Buffer.concat([
    header,
    ...packets.map((packet) => {
      const part = Buffer.alloc(16);
      put(part, 100, 0);
      put(part, nanos ? 123_000_000 : 123_000, 4);
      put(part, packet.length, 8);
      put(part, packet.length, 12);
      return Buffer.concat([part, packet]);
    }),
  ]);
}
async function* chunks(bytes: Buffer, size = 1) {
  for (let offset = 0; offset < bytes.length; offset += size)
    yield bytes.subarray(offset, offset + size);
}

test("matches the keylog/ingress public-random hash before any server reply or TLS secret", () => {
  const expected = clientHelloID(
    Buffer.from(`CLIENT_RANDOM ${random.toString("hex")} private-secret`),
  );
  expect(packetClientHelloID(record(hello))).toBe(expected);
  const fragmented = Buffer.concat([record(hello.subarray(0, 3)), record(hello.subarray(3))]);
  expect(packetClientHelloID(fragmented)).toBe(expected);
  for (let length = 0; length < fragmented.length; length++)
    expect(packetClientHelloID(fragmented.subarray(0, length))).toBeUndefined();
  expect(packetClientHelloID(Buffer.from("private application body"))).toBeUndefined();
  expect(packetClientHelloID(Buffer.from([23, 3, 3, 0, 1, 0]))).toBeUndefined();
});

test("reassembles an early fragmented/reordered ClientHello and retains TCP evidence, not payloads", () => {
  const witness = new PacketWitness(config());
  const events = [
    ...witness.packet(frame(100, undefined, 2), 1, 1000),
    ...witness.packet(frame(111, record(hello).subarray(10)), 1, 1002),
    ...witness.packet(frame(101, record(hello).subarray(0, 10)), 1, 1003),
    ...witness.packet(frame(144, Buffer.from("private application body")), 1, 1004),
    ...witness.packet(frame(200, undefined, 4), 1, 1005),
  ];
  expect(events).toHaveLength(6);
  expect(events[0]).toMatchObject({
    event: "tcp_packet",
    direction: "to_server",
    flags: 2,
    timestamp: 111,
    timestampEcho: 99,
    clientPort: 40000,
  });
  expect(
    events.find((event) => "event" in event && event.event === "tcp_client_hello"),
  ).toMatchObject({
    event: "tcp_client_hello",
    observedSyn: true,
    clientHelloID: createHash("sha256").update(random).digest("hex").slice(0, 32),
    serverAddressID: createHash("sha256").update("192.0.2.1").digest("hex").slice(0, 32),
  });
  expect(events.at(-1)).toMatchObject({ flags: 4 });
  expect(JSON.stringify(events)).not.toMatch(/private|198\.51|192\.0|00010203/);
  expect(witness.close()).toMatchObject({ clientHellos: 1, conflictingBytes: 0 });
});

test("distinguishes a reused tuple and sequence wrap without turning missing SYNs into a match", () => {
  const witness = new PacketWitness(config());
  expect(witness.packet(frame(1, record(hello)), 1, 1000)).toMatchObject([
    { event: "tcp_packet", observedSyn: false },
  ]);
  expect(witness.counters.flowsWithoutSyn).toBe(1);
  witness.packet(frame(0xffffffff, undefined, 2), 1, 1001);
  expect(witness.packet(frame(0, record(hello)), 1, 1002)).toMatchObject([
    { event: "tcp_packet" },
    { event: "tcp_client_hello" },
  ]);
  expect(witness.packet(frame(200, undefined, 2), 1, 1003)[0]).toMatchObject({
    previousSynSequence: 0xffffffff,
  });
});

test("bounds flow/prefix/event memory, reports gaps, and never invents conflicting fingerprints", () => {
  const witness = new PacketWitness(config());
  witness.packet(frame(100, undefined, 2), 1, 0);
  witness.packet(frame(101, record(hello).subarray(0, 10)), 1, 1);
  witness.packet(frame(101, Buffer.alloc(10, 255)), 1, 2);
  expect(witness.counters.conflictingBytes).toBe(1);
  expect(witness.packet(frame(101, record(hello)), 1, 3)).toMatchObject([{ event: "tcp_packet" }]);
  witness.packet(frame(100, undefined, 2, 40001), 1, 4);
  expect(witness.packet(frame(100, undefined, 2, 40002), 1, 5)).toEqual([]);
  expect(witness.counters.capacityGaps).toBe(1);
  for (let i = 0; i < 100; i++) witness.packet(frame(100, undefined, 4), 1, 6 + i);
  expect(witness.counters.suppressedEvents).toBeGreaterThan(0);
  witness.packet(frame(100, undefined, 2, 40002), 1, 31_000);
  expect(witness.close()).toMatchObject({ expiredFlows: 2, flows: 1, clientHellos: 0 });
});

test("reads bounded classic pcap incrementally in both byte orders and timestamp precisions", async () => {
  for (const little of [false, true])
    for (const nanos of [false, true]) {
      const packets = [];
      for await (const packet of capturePackets(chunks(pcap([frame(100)], little, nanos))))
        packets.push(packet);
      expect(packets).toHaveLength(1);
      expect(packets[0]).toMatchObject({ at: 100123, link: 1 });
    }
  for (const bytes of [Buffer.alloc(24), pcap([frame(1)]).subarray(0, -1)]) {
    await expect(
      (async () => {
        for await (const _packet of capturePackets(chunks(bytes))) {
          /* parse only */
        }
      })(),
    ).rejects.toThrow("passive connection observation failed");
  }
  await expect(
    (async () => {
      for await (const _packet of capturePackets(chunks(pcap([Buffer.alloc(257)])))) {
        /* parse only */
      }
    })(),
  ).rejects.toThrow("passive connection observation failed");
});

test("does not accept a broad/invalid capture scope or duplicate allowlist addresses", () => {
  expect(() => packetCaptureConfig.parse({ ...config(), peers: [] })).toThrow();
  expect(() =>
    packetCaptureConfig.parse({
      ...config(),
      peers: [{ id: "private", address: "any or port 80" }],
    }),
  ).toThrow();
  expect(() => packetCaptureConfig.parse({ ...config(), seconds: 1201 })).toThrow();
  expect(
    () =>
      new PacketWitness({
        ...config(),
        peers: [...config().peers, ...config().peers],
      }),
  ).toThrow("passive connection observation failed");
});

test("observes Ethernet VLAN, Linux cooked, raw and loopback capture links", () => {
  const ethernet = frame(100, undefined, 2);
  const ipv4 = ethernet.subarray(14);
  const vlanHeader = Buffer.from(ethernet.subarray(0, 14));
  vlanHeader.writeUInt16BE(0x8100, 12);
  const vlan = Buffer.concat([vlanHeader, Buffer.from([0, 1, 8, 0]), ipv4]);
  const cooked = Buffer.alloc(16);
  cooked.writeUInt16BE(0x0800, 14);
  const cooked2 = Buffer.alloc(20);
  cooked2.writeUInt16BE(0x0800, 0);
  const loopback = Buffer.alloc(4);
  loopback.writeUInt32LE(2);
  for (const [link, bytes] of [
    [1, vlan],
    [113, Buffer.concat([cooked, ipv4])],
    [276, Buffer.concat([cooked2, ipv4])],
    [101, ipv4],
    [0, Buffer.concat([loopback, ipv4])],
  ] as const) {
    const witness = new PacketWitness(config());
    expect(witness.packet(bytes, link, 1000)[0]).toMatchObject({
      event: "tcp_packet",
      flags: 2,
      clientPort: 40000,
    });
    witness.close();
  }
});

test("handles plain IPv6 and leaves fragments, extension headers and malformed options unknown", () => {
  const ipv6 = (packet: Buffer) => {
    const bytes = Buffer.alloc(14 + 40);
    bytes.writeUInt16BE(0x86dd, 12);
    bytes[14] = 0x60;
    bytes.writeUInt16BE(packet.length - 34, 18);
    bytes[20] = 6;
    bytes.set([0x20, 1, 0xd, 0xb8], 22);
    bytes[37] = 2;
    bytes.set([0x20, 1, 0xd, 0xb8], 38);
    bytes[53] = 1;
    return Buffer.concat([bytes, packet.subarray(34)]);
  };
  const witness = new PacketWitness({
    ...config(),
    peers: [{ id: "v6-endpoint", address: "2001:0db8::1" }],
  });
  witness.packet(ipv6(frame(100, undefined, 2)), 1, 1000);
  expect(witness.packet(ipv6(frame(101, record(hello))), 1, 1001)).toMatchObject([
    { event: "tcp_packet", peerID: "v6-endpoint" },
    { event: "tcp_client_hello", peerID: "v6-endpoint" },
  ]);
  const extension = ipv6(frame(102));
  extension[20] = 0;
  expect(witness.packet(extension, 1, 1002)).toEqual([]);
  witness.close();
  const v4 = new PacketWitness(config());
  const fragment = frame(100);
  fragment.writeUInt16BE(0x2000, 20);
  expect(v4.packet(fragment, 1, 1000)).toEqual([]);
  const option = frame(100);
  option[57] = 0;
  expect(v4.packet(option, 1, 1001)).toEqual([]);
  expect(v4.counters.ignoredOrUnsupported).toBe(2);
  v4.close();
});

test("does not need to retain a complete packet or handshake body to fingerprint its public random", () => {
  const witness = new PacketWitness(config());
  witness.packet(frame(100, undefined, 2), 1, 1000);
  const bytes = frame(101, Buffer.concat([record(hello), Buffer.alloc(1000, 42)]));
  expect(witness.packet(bytes.subarray(0, 256), 1, 1001)).toMatchObject([
    { event: "tcp_packet", wirePayloadBytes: 1043, capturedPayloadBytes: 190 },
    { event: "tcp_client_hello", wirePayloadBytes: 1043, capturedPayloadBytes: 190 },
  ]);
  witness.close();
});

test("retains bounded early ACK headers and later resets in their observed direction", () => {
  const witness = new PacketWitness(config());
  const reverse = (bytes: Buffer) => {
    const source = Buffer.from(bytes.subarray(26, 30));
    bytes.copy(bytes, 26, 30, 34);
    bytes.set(source, 30);
    bytes.writeUInt16BE(443, 34);
    bytes.writeUInt16BE(40000, 36);
    return bytes;
  };
  witness.packet(frame(100, undefined, 2), 1, 1000);
  const challenge = reverse(frame(200, undefined, 0x10));
  expect(witness.packet(challenge, 1, 1001)).toMatchObject([
    {
      event: "tcp_packet",
      direction: "to_client",
      flags: 0x10,
      sequence: 200,
      acknowledgment: 17,
      timestamp: 111,
      timestampEcho: 99,
    },
  ]);
  for (let i = 0; i < 6; i++) expect(witness.packet(challenge, 1, 1002 + i)).toHaveLength(1);
  expect(witness.packet(challenge, 1, 1008)).toEqual([]);
  expect(witness.packet(reverse(frame(201, undefined, 0x14)), 1, 1009)).toMatchObject([
    {
      event: "tcp_packet",
      direction: "to_client",
      flags: 0x14,
    },
  ]);
  expect(witness.close()).toMatchObject({ packets: 10, suppressedEvents: 0 });
});
