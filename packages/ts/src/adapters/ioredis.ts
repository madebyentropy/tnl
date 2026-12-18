import type { Socket } from "node:net";
import { AbstractConnector, Redis, type RedisOptions } from "ioredis";
import { TnlError } from "../errors.js";
import { activationReplyTimeout } from "../internal/connector/cancellation.js";
import type { LocalConnectionRegistry } from "../internal/connector/client.js";
import { DriverSocket } from "../internal/connector/driver_socket.js";
import type { ServiceDriver } from "../internal/connector/deployment_types.js";
import type { TnlStreamConnectionRegistry } from "../project.js";
import { waitForRelease } from "./drain.js";

type TransportOption =
  | "Connector"
  | "host"
  | "port"
  | "path"
  | "family"
  | "tls"
  | "sentinels"
  | "name"
  | "connector";
const forbidden = [
  "Connector",
  "host",
  "port",
  "path",
  "family",
  "tls",
  "sentinels",
  "name",
  "connector",
] satisfies TransportOption[];
export type IoredisOptions = Omit<RedisOptions, TransportOption>;
type Connection = LocalConnectionRegistry["tcp"] | TnlStreamConnectionRegistry["tcp"];

/** creates an ordinary standalone ioredis client over a selected TCP service. */
export function ioredis(options: IoredisOptions = {}): ServiceDriver<"tcp", Connection, Redis> {
  if (typeof options !== "object" || options === null || forbidden.some((key) => key in options))
    throw new TnlError("sdk.configuration_invalid");
  const config = { ...options };
  const closes = new WeakMap<Redis, (deadline?: Date, signal?: AbortSignal) => Promise<void>>();
  return {
    protocol: "tcp",
    create(connection) {
      let retiring = false;
      const sockets = new Set<DriverSocket>();
      const clients = new Set<Redis>();
      const open = "open" in connection ? connection.open : undefined;
      class Connector extends AbstractConnector {
        #socket?: DriverSocket;
        #timeout: number;

        constructor(options: unknown) {
          super(2_000);
          this.#timeout =
            typeof options === "object" &&
            options !== null &&
            "connectTimeout" in options &&
            typeof options.connectTimeout === "number"
              ? options.connectTimeout
              : activationReplyTimeout;
        }

        override async connect(): Promise<Socket> {
          if (retiring || !open) throw new TnlError("sdk.client_closed");
          const socket = new DriverSocket(open);
          this.#socket = socket;
          sockets.add(socket);
          socket.once("end", () => socket.destroy());
          socket.once("close", () => sockets.delete(socket));
          await socket.ready(this.#timeout);
          // ioredis uses the Socket type, but only calls stream methods on
          // an already connected socket through this hook.
          return socket as unknown as Socket;
        }

        override disconnect(): void {
          this.#socket?.destroy();
        }
      }
      const transport =
        "open" in connection
          ? { Connector }
          : { host: connection.host, port: connection.port, tls: connection.ssl };
      class ScopedRedis extends Redis {
        constructor(settings: IoredisOptions) {
          // reject pending commands on the first disconnect. reconnecting for
          // later work must not resubmit a write whose reply was lost.
          super({
            ...settings,
            ...transport,
            ...(open && { connectTimeout: settings.connectTimeout ?? activationReplyTimeout }),
            autoResendUnfulfilledCommands: false,
            maxRetriesPerRequest: 0,
            reconnectOnError: (error) => Boolean(settings.reconnectOnError?.(error)),
          });
          clients.add(this);
        }

        override connect(...args: Parameters<Redis["connect"]>): Promise<void> {
          if (retiring) return Promise.reject(new TnlError("sdk.client_closed"));
          return super.connect(...args);
        }

        override duplicate(override: Partial<RedisOptions> = {}): Redis {
          if (retiring) throw new TnlError("sdk.client_closed");
          if (clients.size >= 64) throw new TnlError("sdk.client_capacity");
          if (forbidden.some((key) => key in override))
            throw new TnlError("sdk.configuration_invalid");
          return new ScopedRedis({ ...config, ...override });
        }
      }
      const redis = new ScopedRedis(config);
      closes.set(redis, async (deadline, signal) => {
        retiring = true;
        // a quiet Redis session may hold WATCH state or subscriptions. only
        // the app knows when it can give up that socket before the cutoff.
        const sessions: Promise<void>[] = [];
        for (const client of clients) {
          client.options.retryStrategy = null;
          if (client.status === "wait" || client.status === "reconnecting") {
            client.options.enableOfflineQueue = false;
            client.disconnect();
          } else if (deadline && client.status !== "end") {
            sessions.push(new Promise<void>((resolve) => client.once("end", resolve)));
          }
        }
        if (deadline && sessions.length)
          await waitForRelease(
            Promise.all(sessions).then(() => {}),
            deadline,
            signal,
          );
        const local: Promise<void>[] = [];
        for (const client of clients) {
          const socket = client.stream;
          if (!open && socket && !socket.closed) {
            local.push(new Promise<void>((resolve) => socket.once("close", resolve)));
          }
          client.disconnect();
          if (!open) socket?.destroy();
        }
        clients.clear();
        await Promise.all(local);
        await Promise.all(
          [...sockets].map(
            (socket) =>
              new Promise<void>((resolve) => {
                socket.once("close", resolve);
                socket.destroy();
              }),
          ),
        );
      });
      return redis;
    },
    async close(redis) {
      await closes.get(redis)?.();
    },
    async drain(redis, deadline, signal) {
      await closes.get(redis)?.(deadline, signal);
    },
  };
}
