import driver from "postgres";
import { TnlError } from "../errors.js";
import { activationReplyTimeout } from "../internal/connector/cancellation.js";
import type { LocalConnectionRegistry } from "../internal/connector/client.js";
import { DriverSocket } from "../internal/connector/driver_socket.js";
import type { ServiceDriver } from "../internal/connector/deployment_types.js";
import type { TnlStreamConnectionRegistry } from "../project.js";
import { waitForRelease } from "./drain.js";

type TransportOption = "host" | "port" | "ssl" | "path" | "hostname" | "socket" | "shared";
type Connection = LocalConnectionRegistry["postgres"] | TnlStreamConnectionRegistry["postgres"];
export type PostgresOptions = Omit<driver.Options<{}>, TransportOption>;

/** creates an ordinary Postgres.js client over the selected service. */
export function postgres(
  options: PostgresOptions,
): ServiceDriver<"postgres", Connection, driver.Sql> {
  if (
    typeof options !== "object" ||
    options === null ||
    ["host", "port", "ssl", "path", "hostname", "socket", "shared"].some((key) => key in options)
  )
    throw new TnlError("sdk.configuration_invalid");
  const config = { ...options, idle_timeout: options.idle_timeout ?? 10 };
  const owners = new WeakMap<driver.Sql, (deadline: Date, signal?: AbortSignal) => Promise<void>>();
  return {
    protocol: "postgres",
    create(connection) {
      const sockets = new Map<DriverSocket, Promise<void>>();
      let closed = false;
      const connectTimeout = config.connect_timeout ?? activationReplyTimeout / 1000;
      // Postgres.js's socket hook expects an established socket, unlike pg.
      const transport =
        "open" in connection
          ? {
              host: "localhost",
              port: 5432,
              ssl: false,
              connect_timeout: connectTimeout,
              async socket() {
                if (closed) throw new TnlError("sdk.client_closed");
                const socket = new DriverSocket(connection.open);
                sockets.set(
                  socket,
                  new Promise<void>((resolve) => {
                    socket.once("close", () => {
                      sockets.delete(socket);
                      resolve();
                    });
                  }),
                );
                await socket.ready(connectTimeout * 1000);
                return socket;
              },
            }
          : {
              // Postgres.js parses scalar hosts as host:port, splitting ::1. its
              // multi-host form accepts parallel arrays even for a single endpoint.
              host: [connection.host] as unknown as string,
              port: [connection.port] as unknown as number,
              ssl: connection.ssl,
            };
      const sql = driver({ ...config, ...transport });
      // unlike sql.begin, releasing a sql.reserve() after end has started
      // does not complete the driver's shutdown. wait for explicit borrowers
      // first, against the same deadline as the subsequent end.
      const reserve = sql.reserve;
      const released = Promise.withResolvers<void>();
      const waiting = new Set<() => void>();
      let borrowed = 0;
      const returned = () => {
        if (--borrowed === 0 && closed) released.resolve();
      };
      sql.reserve = () => {
        const next = Promise.withResolvers<driver.ReservedSql>();
        const cancel = () => next.reject(new TnlError("sdk.client_closed"));
        if (closed) cancel();
        else {
          waiting.add(cancel);
          void reserve().then(
            (session) => {
              if (!waiting.delete(cancel)) return session.release();
              borrowed++;
              const release = session.release;
              session.release = () => {
                session.release = () => {};
                release();
                returned();
              };
              next.resolve(session);
            },
            (error: unknown) => {
              waiting.delete(cancel);
              next.reject(error);
            },
          );
        }
        return next.promise;
      };
      // end's timeout cannot be shortened once it starts. keep the wait
      // interruptible through COMMIT or ROLLBACK, including a quiet callback.
      sql.begin = new Proxy(sql.begin, {
        async apply(begin, self, args) {
          if (closed) throw new TnlError("sdk.client_closed");
          borrowed++;
          try {
            return await Reflect.apply(begin, self, args);
          } finally {
            returned();
          }
        },
      });
      // while an existing borrower can still use its session, the top-level
      // tag and other query entrypoints must no longer accept new work.
      const client = new Proxy(sql, {
        apply(tag, self, args) {
          if (closed) throw new TnlError("sdk.client_closed");
          return Reflect.apply(tag, self, args);
        },
        get(target, key, receiver) {
          if (
            closed &&
            ["unsafe", "file", "notify", "listen", "subscribe", "largeObject"].includes(String(key))
          )
            throw new TnlError("sdk.client_closed");
          return Reflect.get(target, key, receiver);
        },
      });
      owners.set(client, async (deadline, signal) => {
        closed = true;
        for (const cancel of waiting) cancel();
        waiting.clear();
        try {
          if (borrowed) await waitForRelease(released.promise, deadline, signal);
          const remaining = signal?.aborted ? 0 : Math.max(0, deadline.getTime() - Date.now());
          await sql.end({ timeout: remaining / 1000 });
        } finally {
          const pending = [...sockets];
          for (const [socket] of pending) socket.destroy();
          await Promise.all(pending.map(([, joined]) => joined));
        }
      });
      return client;
    },
    async close(sql) {
      await owners.get(sql)?.(new Date(Date.now() + 5_000));
    },
    async drain(sql, deadline, signal) {
      await owners.get(sql)?.(deadline, signal);
    },
  };
}
