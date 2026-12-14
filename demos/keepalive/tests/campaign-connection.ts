import { randomUUID } from "node:crypto";
import { isIP, Socket } from "node:net";
import { TLSSocket } from "node:tls";
import {
  networkAddressID,
  networkFailure,
  publicClientRandomID,
} from "./connection-diagnostics.ts";

// read only the public client random, never the traffic-secret field. ingress
// hashes these same 32 bytes for client_hello_id. no keylog file is written.
export function clientHelloID(line: Buffer): string | undefined {
  const space = line.subarray(0, 49).indexOf(32);
  if (space < 1 || space > 48 || line.length < space + 66 || line[space + 65] !== 32)
    return undefined;
  const random = line.subarray(space + 1, space + 65).toString("latin1");
  if (!/^[a-fA-F0-9]{64}$/.test(random)) return undefined;
  return publicClientRandomID(Buffer.from(random, "hex"));
}

type Phase =
  | "socket"
  | "lookup"
  | "tcp_attempt"
  | "tcp_attempt_failed"
  | "tcp_attempt_timeout"
  | "tcp_connected"
  | "tls_ready"
  | "remote_end"
  | "error"
  | "close"
  | "observer_closed";
type Event = {
  phase: Phase;
  elapsedMs: number;
  family?: number;
  causes?: ReturnType<typeof networkFailure>;
};

export function observeCampaignConnection(
  socket: Socket,
  initiator: { requestID: string; runID: string },
  record: (event: string, fields: object) => void,
  observationFailed: () => void,
  removed: () => void,
) {
  const id = randomUUID();
  const began = performance.now();
  const startedAt = Date.now();
  const events: Event[] = [];
  const listeners: (() => void)[] = [];
  let suppressed = 0;
  let hello: string | undefined;
  let dnsMs: number | undefined;
  let tcpMs: number | undefined;
  let tlsMs: number | undefined;
  let endpoint:
    | {
        localPort: number;
        remotePort: number;
        remoteAddressID: string;
        family: 4 | 6;
      }
    | undefined;
  let hadError: boolean | undefined;
  let closed = false;
  const elapsed = () => performance.now() - began;
  const phase = (value: Phase, error?: unknown, family?: number) => {
    const event: Event = {
      phase: value,
      elapsedMs: elapsed(),
      ...(family === 4 || family === 6 ? { family } : {}),
      ...(error == null ? {} : { causes: networkFailure(error) }),
    };
    if (events.length < 16) events.push(event);
    else suppressed++;
  };
  const snapshot = () => ({
    connectionID: id,
    initiatedByRequestID: initiator.requestID,
    runID: initiator.runID,
    startedAt,
    totalMs: elapsed(),
    dnsMs: dnsMs ?? null,
    tcpMs: tcpMs ?? null,
    tlsMs: tlsMs ?? null,
    clientHelloID: hello ?? null,
    clientHelloIDSource: hello === undefined ? "unavailable" : "keylog",
    preTLSCorrelationAvailable: false,
    endpoint: endpoint ?? null,
    socketBytesRead: socket.bytesRead,
    socketBytesWritten: socket.bytesWritten,
    hadError: hadError ?? null,
    events: [...events],
    suppressed,
  });
  const detach = () => {
    for (const remove of listeners.splice(0)) remove();
  };
  const finish = (value: "close" | "observer_closed") => {
    if (closed) return;
    closed = true;
    phase(value);
    try {
      record("connection_trace", { ...snapshot(), termination: value });
    } finally {
      detach();
      removed();
    }
  };
  const listen = (name: string, callback: (...args: unknown[]) => void) => {
    const listener = (...args: unknown[]) => {
      try {
        callback(...args);
      } catch {
        // observation must not throw into the existing socket owner.
        observationFailed();
      }
    };
    socket.on(name, listener);
    listeners.push(() => socket.off(name, listener));
  };
  phase("socket");
  listen("lookup", (error) => {
    dnsMs = elapsed();
    phase("lookup", error);
  });
  listen("connectionAttempt", (_address, _port, family) =>
    phase("tcp_attempt", undefined, typeof family === "number" ? family : undefined),
  );
  listen("connectionAttemptFailed", (_address, _port, family, error) =>
    phase("tcp_attempt_failed", error, typeof family === "number" ? family : undefined),
  );
  listen("connectionAttemptTimeout", (_address, _port, family) =>
    phase("tcp_attempt_timeout", undefined, typeof family === "number" ? family : undefined),
  );
  listen("connect", () => {
    tcpMs = elapsed();
    const { localPort, remotePort, remoteAddress } = socket;
    const family = remoteAddress === undefined ? 0 : isIP(remoteAddress);
    const remoteAddressID =
      remoteAddress === undefined ? undefined : networkAddressID(remoteAddress);
    if (
      localPort !== undefined &&
      localPort >= 1 &&
      localPort <= 65535 &&
      remotePort !== undefined &&
      remotePort >= 1 &&
      remotePort <= 65535 &&
      remoteAddressID !== undefined &&
      (family === 4 || family === 6)
    )
      endpoint = {
        localPort,
        remotePort,
        remoteAddressID,
        family,
      };
    phase("tcp_connected");
  });
  if (socket instanceof TLSSocket) {
    listen("keylog", (line) => {
      if (hello === undefined && Buffer.isBuffer(line)) hello = clientHelloID(line);
    });
    listen("secureConnect", () => {
      tlsMs = elapsed();
      phase("tls_ready");
    });
  }
  listen("end", () => phase("remote_end"));
  listen("error", (error) => phase("error", error));
  listen("close", (error) => {
    hadError = typeof error === "boolean" ? error : undefined;
    finish("close");
  });
  return {
    id,
    snapshot,
    close: () => finish("observer_closed"),
  };
}

export type CampaignConnection = ReturnType<typeof observeCampaignConnection>;
