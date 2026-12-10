import { expect, test, vi } from "vitest";
import { probeHostTLS, qualifyHostTLS } from "./post-quantum.ts";

const rejected = {
  code: "tls_failed",
  offered_groups: [29, 23, 24],
  http_admitted: false,
  version: 0,
  curve: 0,
};
const connected = {
  code: "connected",
  offered_groups: [0x11ec, 29],
  http_admitted: true,
  version: 0x0304,
  curve: 0x11ec,
};

test("requires agreeing host and wire evidence before reporting unsupported TLS", () => {
  expect(qualifyHostTLS({ code: "host_upgrade_failed" }, rejected)).toBe(false);
  expect(qualifyHostTLS({ code: "connected" }, connected)).toBe(true);
  expect(() => qualifyHostTLS({ code: "connected" }, rejected)).toThrow();
  expect(() => qualifyHostTLS({ code: "host_upgrade_failed" }, connected)).toThrow();
});

test.each([
  { code: "accept_failed" },
  { code: "setup_failed" },
  { code: "upgrade_failed" },
  { offered_groups: [] },
  { offered_groups: [0x11ec, 29] },
  { http_admitted: true },
  { version: 0x0304 },
  { curve: 0x11ec },
])("does not turn other failures into a missing-hybrid result: %j", (change) => {
  expect(() =>
    qualifyHostTLS({ code: "host_upgrade_failed" }, { ...rejected, ...change }),
  ).toThrow();
});

test.each([
  { code: "tls_failed" },
  { offered_groups: [29] },
  { http_admitted: false },
  { version: 0x0303 },
  { curve: 29 },
])("does not qualify a weaker or incomplete successful handshake: %j", (change) => {
  expect(() => qualifyHostTLS({ code: "connected" }, { ...connected, ...change })).toThrow();
});

test("preflight sends no credentials and closes a successfully upgraded host socket", async () => {
  const socket = { accept: vi.fn(), close: vi.fn() };
  const fetcher = vi.fn<typeof fetch>().mockResolvedValue({
    status: 101,
    webSocket: socket,
  } as unknown as Response);
  expect(await probeHostTLS(fetcher, "127.0.0.1:10005")).toEqual({ code: "connected" });
  expect(fetcher).toHaveBeenCalledWith(
    "https://localhost:10005/tnl/v1/connect",
    expect.objectContaining({
      headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "tnl-yamux-v1" },
    }),
  );
  expect(socket.accept).toHaveBeenCalledOnce();
  expect(socket.close).toHaveBeenCalledWith(1000, "preflight complete");
});

test("only a host fetch failure is a candidate for missing hybrid support", async () => {
  const fetcher = vi.fn<typeof fetch>();
  fetcher.mockRejectedValueOnce(new TypeError("host fetch failed"));
  expect(await probeHostTLS(fetcher, "127.0.0.1:10005")).toEqual({
    code: "host_upgrade_failed",
  });
  fetcher.mockRejectedValueOnce(new Error("workerd internal host error"));
  expect(await probeHostTLS(fetcher, "127.0.0.1:10005")).toEqual({
    code: "host_upgrade_failed",
  });
  const timeout = new DOMException("timeout", "TimeoutError");
  fetcher.mockRejectedValueOnce(timeout);
  await expect(probeHostTLS(fetcher, "127.0.0.1:10005")).rejects.toBe(timeout);
  fetcher.mockResolvedValueOnce(new Response("not upgraded", { status: 503 }));
  await expect(probeHostTLS(fetcher, "127.0.0.1:10005")).rejects.toThrow("did not upgrade");
});
