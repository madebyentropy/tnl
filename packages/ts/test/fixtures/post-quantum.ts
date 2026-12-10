import * as z from "zod";

export const postQuantumProbeSchema = z.strictObject({
  address: z.string().regex(/^127\.0\.0\.1:\d+$/),
  observation_url: z.url().refine((value) => new URL(value).hostname === "127.0.0.1"),
});

export const hostTLSResultSchema = z.strictObject({
  code: z.enum(["connected", "host_upgrade_failed"]),
});
const serverTLSResultSchema = z.strictObject({
  code: z.string(),
  offered_groups: z.array(z.number().int().nonnegative()).min(1),
  http_admitted: z.boolean(),
  version: z.number().int().nonnegative(),
  curve: z.number().int().nonnegative(),
});

// the preflight sends no credentials. the native runner independently verifies
// the acceptor's result; a host fetch error or timeout cannot qualify a runtime.
export async function probeHostTLS(fetcher: typeof fetch, address: string) {
  const signal = AbortSignal.timeout(10_000);
  let response: Response;
  try {
    response = await fetcher(`https://localhost:${address.split(":")[1]}/tnl/v1/connect`, {
      headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "tnl-yamux-v1" },
      signal,
    });
  } catch (error) {
    signal.throwIfAborted();
    if (!(error instanceof Error) || error instanceof DOMException) throw error;
    return { code: "host_upgrade_failed" } as const;
  }
  const socket: unknown = Reflect.get(response, "webSocket");
  if (
    response.status !== 101 ||
    typeof socket !== "object" ||
    socket === null ||
    !("accept" in socket) ||
    typeof socket.accept !== "function" ||
    !("close" in socket) ||
    typeof socket.close !== "function"
  )
    throw new Error("post-quantum preflight did not upgrade its WebSocket");
  socket.accept();
  socket.close(1000, "preflight complete");
  return { code: "connected" } as const;
}

export function qualifyHostTLS(hostInput: unknown, serverInput: unknown): boolean {
  const host = hostTLSResultSchema.parse(hostInput);
  const server = serverTLSResultSchema.parse(serverInput);
  const hybridGroup = 0x11ec;
  if (
    host.code === "connected" &&
    server.code === "connected" &&
    server.http_admitted &&
    server.version === 0x0304 &&
    server.curve === hybridGroup &&
    server.offered_groups.includes(hybridGroup)
  )
    return true;
  if (
    host.code === "host_upgrade_failed" &&
    server.code === "tls_failed" &&
    !server.http_admitted &&
    !server.offered_groups.includes(hybridGroup) &&
    server.version === 0 &&
    server.curve === 0
  )
    return false;
  throw new Error("post-quantum host and acceptor evidence did not agree");
}

export async function observeHostTLS(
  host: unknown,
  probe: z.output<typeof postQuantumProbeSchema>,
  signal: AbortSignal,
): Promise<boolean> {
  const response = await fetch(probe.observation_url, {
    signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
  });
  if (!response.ok) throw new Error("post-quantum acceptor observation failed");
  return qualifyHostTLS(host, await response.json());
}
