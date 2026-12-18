import type { Socket } from "node:net";
import type { PoolConnection } from "mysql2";
import { createPool, type Pool, type PoolOptions } from "mysql2/promise";
import { TnlError } from "../errors.js";
import { activationReplyTimeout } from "../internal/connector/cancellation.js";
import type { LocalConnectionRegistry } from "../internal/connector/client.js";
import type { ServiceDriver } from "../internal/connector/deployment_types.js";
import { waitForRelease } from "./drain.js";

const transport = ["host", "port", "socketPath", "uri", "ssl", "stream", "pool"] as const;
export type Mysql2Options = Omit<PoolOptions, (typeof transport)[number]>;
type Connection = LocalConnectionRegistry["mysql"];

/** creates a mysql2 promise pool. the TLS name and socket destination can differ. */
export function mysql2(options: Mysql2Options): ServiceDriver<"mysql", Connection, Pool> {
  if (typeof options !== "object" || options === null || transport.some((key) => key in options))
    throw new TnlError("sdk.configuration_invalid");
  const config = { ...options, idleTimeout: options.idleTimeout ?? 10_000 };
  const owners = new WeakMap<Pool, (deadline?: Date, signal?: AbortSignal) => Promise<void>>();
  return {
    protocol: "mysql",
    create(connection) {
      const { host, port, ssl, stream } = connection;
      if (typeof stream !== "function") throw new TnlError("sdk.configuration_invalid");
      const sockets = new Set<Socket>();
      const idle = new Map<PoolConnection, ReturnType<typeof setTimeout> | undefined>();
      let retiring = false;
      const drained = Promise.withResolvers<void>();
      const pool = createPool({
        ...config,
        ...("open" in connection && {
          connectTimeout: config.connectTimeout ?? activationReplyTimeout,
        }),
        host,
        port,
        ...(ssl && { ssl: { ...ssl } }),
        stream() {
          const socket = stream();
          sockets.add(socket);
          socket.once("close", () => {
            sockets.delete(socket);
            if (retiring && !sockets.size) drained.resolve();
          });
          return socket;
        },
      });
      // mysql2 can pass a released connection straight to the next waiter
      // without an acquire event. reject that checkout before sending its SQL.
      const checkout = pool.pool.getConnection.bind(pool.pool);
      const waiting = new Set<() => void>();
      pool.pool.getConnection = (callback) => {
        const cancel = () => process.nextTick(callback, new TnlError("sdk.client_closed"));
        if (retiring) return cancel();
        waiting.add(cancel);
        checkout((error, client) => {
          if (waiting.delete(cancel)) callback(error, client);
          else client?.destroy();
        });
      };
      function forget(client: PoolConnection) {
        clearTimeout(idle.get(client));
        idle.delete(client);
      }
      function discard(client: PoolConnection) {
        forget(client);
        client.destroy();
      }
      // mysql2 starts its idle sweeper only when maxIdle < connectionLimit.
      // preserve even a one-connection pool's reuse until its actual idle timeout.
      const sweeps = (config.maxIdle ?? Infinity) < (config.connectionLimit ?? 10);
      pool.pool.on("connection", (client) => {
        client.once("end", () => forget(client));
        client.once("error", () => forget(client));
      });
      pool.pool.on("acquire", forget);
      pool.pool.on("release", (client) => {
        if (retiring) return discard(client);
        idle.set(
          client,
          sweeps ? undefined : setTimeout(discard, config.idleTimeout, client).unref(),
        );
      });
      owners.set(pool, async (deadline, signal) => {
        retiring = true;
        for (const cancel of waiting) cancel();
        waiting.clear();
        if (deadline) {
          // end() would send QUIT to checked-out sessions too.
          for (const client of idle.keys()) discard(client);
          if (sockets.size) await waitForRelease(drained.promise, deadline, signal);
        }
        for (const client of idle.keys()) forget(client);
        // end rejects queued checkouts before a lost socket can trigger
        // another one. its callback alone does not join the underlying TCP.
        const ending = pool.end();
        if (deadline) for (const socket of sockets) socket.destroy();
        try {
          await ending;
        } finally {
          for (const socket of sockets) socket.destroy();
          if (sockets.size) await drained.promise;
        }
      });
      return pool;
    },
    async close(pool) {
      await owners.get(pool)?.();
    },
    async drain(pool, deadline, signal) {
      await owners.get(pool)?.(deadline, signal);
    },
  };
}
