import { createServer, type Socket } from "node:net";
import { expect, test } from "vitest";
import { pg } from "../../src/adapters/node-postgres.js";
import { postgres } from "../../src/adapters/postgres-js.js";
import { mysql2 } from "../../src/adapters/mysql2.js";
import { ioredis } from "../../src/adapters/ioredis.js";
import { clientFactory } from "../../src/internal/connector/client_factory.js";
import { client, environment } from "../../src/node.js";
import * as browser from "../../src/browser.js";

const invalid = expect.objectContaining({ code: "sdk.configuration_invalid" });

test("adapters reject a different service protocol before discovery or opening streams", async () => {
  const services = { orders: { protocol: "postgres" }, cache: { protocol: "tcp" } } as const;
  const local = environment("local", { services });
  const remote = browser.environment("production", {
    project: "acme/shop",
    token: "fixture",
    services,
  });
  try {
    for (const adapter of [pg({}), postgres({}), mysql2({})]) {
      expect(() => Reflect.apply(client, undefined, [local, "cache", adapter])).toThrow(invalid);
      expect(() => Reflect.apply(browser.client, undefined, [remote, "cache", adapter])).toThrow(
        invalid,
      );
    }
    expect(() => Reflect.apply(client, undefined, [local, "orders", ioredis()])).toThrow(invalid);
  } finally {
    await Promise.all([local.close(), remote.close()]);
  }
});

test("driver options cannot redirect the selected service or override its trust", () => {
  for (const [adapter, keys] of [
    [pg, ["host", "port", "connectionString", "connection", "stream", "ssl", "Client"]],
    [postgres, ["host", "port", "hostname", "path", "ssl", "socket", "shared"]],
    [mysql2, ["host", "port", "socketPath", "uri", "ssl", "stream", "pool"]],
    [ioredis, ["host", "port", "tls", "Connector", "sentinels", "path"]],
  ] as const) {
    for (const key of keys)
      expect(() => Reflect.apply(adapter, undefined, [{ [key]: false }])).toThrow(invalid);
  }
});

const redisOptions = { disableClientInfo: true, enableReadyCheck: false };

// accept one RESP command at a time so a test can drop the connection after
// receiving a complete write but before delivering its reply.
async function redisServer(reply: (socket: Socket, command: string) => void) {
  const peers = new Set<Socket>();
  const server = createServer((socket) => {
    peers.add(socket);
    socket.once("close", () => peers.delete(socket));
    let input = "";
    socket.setEncoding("utf8").on("data", (data) => {
      input += data;
      for (;;) {
        const lines = input.split("\r\n");
        const count = Number(lines[0]?.slice(1));
        if (!count || lines.length < 2 * count + 2) return;
        input = lines.slice(2 * count + 1).join("\r\n");
        reply(socket, lines[2]?.toLowerCase() ?? "");
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("missing Redis listener");
  return {
    connection: { host: address.address, port: address.port },
    async close() {
      for (const socket of peers) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test.each(["lost reply", "reconnect on error"])(
  "Redis does not resend a write after %s",
  async (failure) => {
    const received: string[] = [];
    const server = await redisServer((socket, command) => {
      received.push(command);
      if (command !== "incr") socket.write("+PONG\r\n");
      else if (failure === "lost reply") socket.destroy();
      else socket.write("-ERR rejected\r\n");
    });
    const adapter = ioredis({
      ...redisOptions,
      autoResendUnfulfilledCommands: true,
      reconnectOnError: () => 2,
      retryStrategy: () => 1,
    });
    const redis = await adapter.create(server.connection);
    try {
      await new Promise<void>((resolve) => redis.once("ready", resolve));
      const reconnected = new Promise<void>((resolve) => redis.once("ready", resolve));
      await expect(redis.incr("counter")).rejects.toThrow();
      await reconnected;
      expect(await redis.ping()).toBe("PONG");
      expect(received).toEqual(["incr", "ping"]);
    } finally {
      await adapter.close(redis);
      await server.close();
    }
  },
);

test("Redis keeps WATCH and duplicate sessions until release or explicit shutdown", async () => {
  const server = await redisServer((socket) => socket.write("+OK\r\n"));
  let sequence = 0;
  const get = clientFactory(
    async () => ({
      key: "redis",
      connection: server.connection,
      ...(sequence ? { handoff: { sequence, drain_until: Date.now() + 60_000 } } : {}),
    }),
    ioredis(redisOptions),
  );
  try {
    const redis = await get();
    const duplicate = redis.duplicate();
    const lazy = redis.duplicate({ lazyConnect: true });
    expect(() => redis.duplicate({ host: "elsewhere" })).toThrow(invalid);
    await redis.watch("value");
    await duplicate.ping();
    const original = redis.stream;
    sequence++;
    const next = await get();
    expect(next).not.toBe(redis);
    expect(await next.ping()).toBe("OK");
    expect(await redis.unwatch()).toBe("OK");
    expect(redis.stream).toBe(original);
    expect(await duplicate.ping()).toBe("OK");
    expect(lazy.stream).toBeUndefined();
    expect(() => redis.duplicate()).toThrow(expect.objectContaining({ code: "sdk.client_closed" }));
    await get.close();
    for (const client of [redis, duplicate, next]) expect(client.stream.destroyed).toBe(true);
    await expect(redis.connect()).rejects.toMatchObject({ code: "sdk.client_closed" });
  } finally {
    await get.close();
    await server.close();
  }
});

test("the Redis cutoff interrupts a blocking read without another open", async () => {
  const sent = Promise.withResolvers<void>();
  let opens = 0;
  const adapter = ioredis(redisOptions);
  const redis = await adapter.create({
    async open() {
      opens++;
      return {
        readable: new ReadableStream<Uint8Array>(),
        writable: new WritableStream<Uint8Array>({ write: () => sent.resolve() }),
        async close() {},
      };
    },
  });
  const blocked = expect(redis.blpop("queue", 0)).rejects.toThrow();
  await sent.promise;
  await adapter.drain?.(redis, new Date(0));
  await blocked;
  expect(opens).toBe(1);
  expect(redis.stream.destroyed).toBe(true);
});

test("a retiring Redis subscription receives messages until the app disconnects", async () => {
  const subscribed = Promise.withResolvers<Socket>();
  const server = await redisServer((socket, command) => {
    if (command !== "subscribe") return;
    socket.write("*3\r\n$9\r\nsubscribe\r\n$4\r\nnews\r\n:1\r\n");
    subscribed.resolve(socket);
  });
  const adapter = ioredis(redisOptions);
  const redis = await adapter.create(server.connection);
  try {
    await redis.subscribe("news");
    const peer = await subscribed.promise;
    const message = Promise.withResolvers<string[]>();
    redis.once("message", (name, value) => message.resolve([name, value]));
    const draining = adapter.drain?.(redis, new Date(Date.now() + 60_000));
    peer.write("*3\r\n$7\r\nmessage\r\n$4\r\nnews\r\n$5\r\nhello\r\n");
    expect(await message.promise).toEqual(["news", "hello"]);
    redis.disconnect();
    await draining;
    expect(redis.stream.destroyed).toBe(true);
  } finally {
    await server.close();
  }
});
