import { createServer } from "node:http";
import type { Socket } from "node:net";
import { expect, test } from "vitest";
import { nodeIngressProbe } from "../src/internal/ingress_node.js";

test("a canceled Node ingress probe closes before a stalled upgrade completes", async () => {
  const server = createServer();
  const sockets = new Set<Socket>();
  const upgraded = Promise.withResolvers<void>();
  const transportClosed = Promise.withResolvers<void>();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => {
      sockets.delete(socket);
    });
  });
  // observe the request without completing its upgrade.
  server.on("upgrade", (_request, socket) => {
    socket.once("close", () => transportClosed.resolve());
    socket.once("end", () => socket.end());
    socket.resume();
    upgraded.resolve();
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("missing fixture address");
    const { socket } = await nodeIngressProbe(
      `ws://127.0.0.1:${address.port}/tnl/v1/ingress`,
      new AbortController().signal,
    );
    const closed = new Promise<void>((resolve) => {
      socket.addEventListener("close", () => resolve());
    });
    await upgraded.promise;
    expect(socket.readyState).toBe(0);
    socket.close(1000);
    await Promise.race([
      Promise.all([closed, transportClosed.promise]),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("probe did not confirm closure")), 1000);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
});
