import { once } from "node:events";
import { createServer, type AddressInfo } from "node:net";
import { createServer as tlsServer, createSecureContext } from "node:tls";
import { test, expect, vi } from "vitest";
import { TnlError } from "../../src/errors.js";
import { nativeStreams } from "../../src/internal/connector/native_stream.js";
import { transportIDSchema } from "../../src/internal/values.js";
import { cert, key } from "../fixtures/local-tls.js";

test.each(["ready", "cancel", "timeout"])(
  "visitor TLS waits for a sleeping listener: %s",
  async (outcome) => {
    const hello = Promise.withResolvers<() => void>();
    const server = tlsServer({
      key,
      cert,
      SNICallback(_name, callback) {
        hello.resolve(() => callback(null, createSecureContext({ key, cert })));
      },
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const owner = nativeStreams();
    const abort = new AbortController();
    const open = owner.open(async () => ({
      protocol: "http",
      host: "127.0.0.1",
      url: "https://api.tnl.invalid",
      ssl: { servername: "api.tnl.invalid", rejectUnauthorized: true, ca: cert },
      port: (server.address() as AddressInfo).port,
      expires: Date.now() + 120_000,
      transportID: transportIDSchema.parse("ctg_aaaaaaaaaaaaaaaaaaaaaa"),
    }));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const result = open({ signal: abort.signal });
      const failed = outcome === "ready" ? undefined : expect(result).rejects.toThrow();
      const resume = await hello.promise;
      if (outcome === "cancel") abort.abort();
      else if (outcome === "timeout") vi.advanceTimersByTime(100_000);
      else {
        vi.advanceTimersByTime(75_000);
        resume();
        await (await result).close();
      }
      await failed;
    } finally {
      vi.useRealTimers();
      await owner.close(new TnlError("sdk.client_closed"));
      server.close();
      await once(server, "close");
    }
  },
);

test("native open joins sockets and allows a reply after write EOF", async () => {
  const listener = createServer({ allowHalfOpen: true }, (socket) => {
    socket.on("data", () => {});
    socket.on("end", () => socket.end("reply"));
  });
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  const owner = nativeStreams();
  const open = owner.open(async () => ({
    protocol: "tcp",
    host: "127.0.0.1",
    port: (listener.address() as AddressInfo).port,
    expires: Date.now() + 10_000,
    transportID: transportIDSchema.parse("ctg_aaaaaaaaaaaaaaaaaaaaaa"),
  }));
  const reason = new TnlError("sdk.client_closed");
  try {
    const stream = await open();
    const writer = stream.writable.getWriter();
    const reader = stream.readable.getReader();
    await writer.write(new TextEncoder().encode("request"));
    await writer.close();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe("reply");
    expect((await reader.read()).done).toBe(true);
    const waiting = await open();
    const pending = waiting.readable.getReader().read();
    const failure = expect(pending).rejects.toMatchObject({ code: "sdk.connection_unavailable" });
    await owner.close(reason);
    await failure;
    await expect(open()).rejects.toBe(reason);
  } finally {
    await owner.close(reason);
    listener.close();
    await once(listener, "close");
  }
});
