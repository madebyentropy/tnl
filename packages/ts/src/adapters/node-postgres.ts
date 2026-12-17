import { Socket } from "node:net";
import driver, { type Pool, type PoolClient, type PoolConfig } from "pg";
import { TnlError } from "../errors.js";
import { DriverSocket } from "../internal/connector/driver_socket.js";
import type { LocalConnectionRegistry } from "../internal/connector/client.js";
import type { ServiceDriver } from "../internal/connector/deployment_types.js";
import type { TnlStreamConnectionRegistry } from "../project.js";

type Connection = LocalConnectionRegistry["postgres"] | TnlStreamConnectionRegistry["postgres"];
const transport = [
  "connectionString",
  "connection",
  "host",
  "port",
  "ssl",
  "stream",
  "Client",
] as const;
export type PgOptions = Omit<PoolConfig, (typeof transport)[number]>;

// pg stops serving its checkout queue at end(), but doesn't reject waiters
// without connectionTimeoutMillis. fence only requests that have no client yet.
type Checkout = Parameters<Pool["connect"]>[0];
class ServicePool extends driver.Pool {
  readonly waiting = new Set<() => void>();
  readonly checkedOut = new Set<() => void>();

  override connect(): Promise<PoolClient>;
  override connect(callback: Checkout): void;
  override connect(callback?: Checkout): Promise<PoolClient> | void {
    if (!callback) {
      return new Promise<PoolClient>((resolve, reject) => {
        this.connect((err, client) => (client ? resolve(client) : reject(err)));
      });
    }
    const cancel = () => callback(new TnlError("sdk.client_closed"), undefined, () => {});
    this.waiting.add(cancel);
    super.connect((err, client, release) => {
      if (!this.waiting.delete(cancel)) return client?.release(true);
      if (!client) return callback(err, client, release);
      // pg waits for release even if the socket has already closed. return
      // overdue checkouts ourselves and allow the borrower's later finally.
      let forced = false;
      const discard = () => {
        forced = true;
        this.checkedOut.delete(discard);
        release(true);
      };
      this.checkedOut.add(discard);
      client.release = (reason) => {
        if (forced) return;
        this.checkedOut.delete(discard);
        release(reason);
      };
      callback(err, client, client.release);
    });
  }
}

/** creates an ordinary pg pool scoped to the selected tnl service. */
export function pg(options: PgOptions): ServiceDriver<"postgres", Connection, Pool> {
  if (typeof options !== "object" || options === null || transport.some((key) => key in options))
    throw new TnlError("sdk.configuration_invalid");
  const config = { ...options };
  const sockets = new WeakMap<Pool, Set<Socket | DriverSocket>>();
  // pg stops issuing clients, closes idle sockets and waits for release.
  async function close(pool: Pool, deadline?: Date, signal?: AbortSignal) {
    const ending = pool.end();
    if (pool instanceof ServicePool) {
      for (const cancel of pool.waiting) cancel();
      pool.waiting.clear();
    }
    const active = sockets.get(pool);
    const stop = () => {
      if (pool instanceof ServicePool) {
        for (const discard of pool.checkedOut) discard();
      }
      for (const socket of active ?? []) socket.destroy();
    };
    const timer = deadline && setTimeout(stop, Math.max(0, deadline.getTime() - Date.now()));
    signal?.addEventListener("abort", stop, { once: true });
    if (signal?.aborted) stop();
    // pg-pool can remove a client from its inventory before its socket closes.
    try {
      await ending;
      await Promise.all(
        [...(active ?? [])].map(
          (socket) => new Promise<void>((resolve) => socket.once("close", resolve)),
        ),
      );
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", stop);
    }
  }
  return {
    protocol: "postgres",
    create(connection) {
      const active = new Set<Socket | DriverSocket>();
      const pool = new ServicePool({
        ...config,
        ...("host" in connection
          ? { host: connection.host, port: connection.port, ssl: connection.ssl }
          : { ssl: false }),
        stream() {
          // Go already verified visitor TLS for streams. pg negotiates it
          // itself when dialing a native listener.
          const socket = "host" in connection ? new Socket() : new DriverSocket(connection.open);
          active.add(socket);
          socket.once("close", () => active.delete(socket));
          return socket;
        },
      });
      sockets.set(pool, active);
      return pool;
    },
    close,
    drain: close,
  };
}
