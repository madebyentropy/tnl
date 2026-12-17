import type { TnlProtocol } from "./config.js";
import type { ProjectServiceMetadata, ServiceProtocol } from "./internal/project/runtime.js";
import type { NativeTLSOptions } from "./internal/connector/snapshot.js";

export type ServiceFacts = Readonly<Record<string, Readonly<{ protocol: ServiceProtocol }>>>;

/** browser-safe addresses only; native credentials are returned by node methods. */
export type TnlProtocolRegistry = {
  [Protocol in ServiceProtocol]: Omit<
    Extract<ProjectServiceMetadata, { protocol: Protocol }>,
    "paths"
  >;
};

/** native TLS options exist only in the result of a node connection method. */
export type TnlNativeTLSOptions = NativeTLSOptions;

/** standard fetch calls, independent of platform-specific static helpers. */
export type TnlFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface TnlConnectionRegistry {
  postgres: {
    readonly host: "127.0.0.1";
    readonly port: number;
    readonly ssl: TnlNativeTLSOptions;
    readonly open: TnlOpenStream;
  };
  mysql: {
    /** mysql2 verifies this hostname; stream dials the native loopback listener. */
    readonly host: string;
    readonly port: number;
    readonly ssl: TnlNativeTLSOptions & { readonly verifyIdentity: true };
    /** a fresh socket for each ordinary mysql2 connection, including pools. */
    readonly stream: () => import("node:net").Socket;
    readonly open: TnlOpenStream<TnlTLSStream>;
  };
  tcp: { readonly host: "127.0.0.1"; readonly port: number; readonly open: TnlOpenStream };
  http: {
    readonly url: `https://${string}`;
    readonly fetch: TnlFetch;
    readonly open: TnlOpenStream;
  };
  kubernetes: {
    readonly server: `https://${string}`;
    readonly kubeconfig: string;
    readonly context: string;
    readonly open: TnlOpenStream;
  };
}

/**
 * a bounded application byte stream. writable.close sends EOF without discarding
 * the response; close cancels and joins both I/O directions.
 */
export interface TnlStream {
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  close(): Promise<void>;
}

/** the driver calls this after its mysql sslrequest and before credentials. */
export interface TnlTLSStream extends TnlStream {
  startTls(): Promise<void>;
}

export type TnlOpenStream<Stream extends TnlStream = TnlStream> = (
  options?: Readonly<{ signal?: AbortSignal }>,
) => Promise<Stream>;

/**
 * browser/worker capabilities, not native driver socket options. no loopback
 * listener, filesystem kubeconfig, node socket, or application credentials.
 * http, kubernetes, and postgres open verify tls in go before returning. mysql
 * drivers must send sslrequest and await startTls before sending credentials.
 * http and kubernetes fetch use only the selected service, with manual redirects.
 *
 * these contracts require a portable, stream-aware driver adapter. stock pg,
 * mysql2, and filesystem-based kubernetes clients are not browser drivers.
 * using node drivers in a worker requires the platform's node compatibility
 * mode and a driver-specific socket adapter.
 * tnl itself needs no node compatibility mode for these stream/fetch contracts.
 *
 * @example
 * const getDatabase = deployment.client("db", {
 *   create: ({ open }) => portableDriver({ open, user, password }),
 *   close: (client) => client.close(),
 * });
 */
export interface TnlStreamConnectionRegistry {
  postgres: Readonly<{ open: TnlOpenStream }>;
  mysql: Readonly<{ open: TnlOpenStream<TnlTLSStream> }>;
  tcp: Readonly<{ open: TnlOpenStream }>;
  http: Readonly<{ url: `https://${string}`; fetch: TnlFetch; open: TnlOpenStream }>;
  kubernetes: Readonly<{
    server: `https://${string}`;
    fetch: TnlFetch;
    open: TnlOpenStream;
  }>;
}

/** callbacks adapt ordinary drivers without adding a driver-specific tnl wrapper. */
export type TnlClientOptions<Connection, Client> = Readonly<{
  create(connection: Connection): Client | PromiseLike<Client>;
  close(client: Client): void | PromiseLike<void>;
  /** on publisher withdrawal, close idle connections and let checked-out work finish.
   * replaces close for that pool. the deadline belongs to the retiring publisher.
   * the signal aborts when the getter or its environment closes. */
  drain?(client: Client, deadline: Date, signal?: AbortSignal): void | PromiseLike<void>;
}>;

/** each call selects current native authority before returning its cached client. */
export type TnlClientFactory<Client> = {
  (): Promise<Client>;
  /** join pending creation and close only this factory's ordinary clients. */
  close(): Promise<void>;
};

type DeepReadonly<Value> = Value extends object
  ? { readonly [Key in keyof Value]: DeepReadonly<Value[Key]> }
  : Value;

export type TnlResolvedConfig<Input> = Input extends (...args: never[]) => infer Result
  ? Awaited<Result>
  : Input;
type Field<Value, Key extends PropertyKey, Fallback = never> = Key extends keyof Value
  ? Value[Key]
  : Fallback;
type Protocol<Service> = Service extends unknown
  ? { [P in TnlProtocol]: Service extends Record<P, unknown> ? P : never }[TnlProtocol]
  : never;
type Mount<Value> = Value extends string
  ? { service: Value; url: `https://${string}`; stripPrefix: boolean }
  : { service: Field<Value, "service">; url: `https://${string}`; stripPrefix: boolean };
type Mounts<Paths> = { readonly [Key in keyof Paths]: Mount<Paths[Key]> };
type HTTPFields<Service> = Service extends { http?: infer HTTP }
  ? HTTP extends unknown
    ? { readonly [Key in keyof HTTP as Key extends "paths" ? Key : never]: Mounts<HTTP[Key]> }
    : {}
  : {};
export type TnlServiceMetadata<Service> = Service extends unknown
  ? DeepReadonly<TnlProtocolRegistry[Protocol<Service>] & HTTPFields<Service>>
  : never;
export type TnlService<Service> =
  | TnlServiceMetadata<NonNullable<Service>>
  | (undefined extends Service ? undefined : never);
type Environments<Config> = NonNullable<Field<Config, "environments", {}>>;
type Bindings<Config, Env extends PropertyKey> = NonNullable<
  Field<NonNullable<Field<Environments<Config>, Env, {}>>, "services", {}>
>;
type ServiceNames<Config> = {
  [Env in keyof Environments<Config>]: keyof Bindings<Config, Env>;
}[keyof Environments<Config>] &
  string;
type Binding<Config, Name extends PropertyKey> = {
  [Env in keyof Environments<Config>]: Field<Bindings<Config, Env>, Name>;
}[keyof Environments<Config>];
export type TnlStableServiceNames<Config> = Config extends unknown
  ? string extends ServiceNames<Config>
    ? { error: "declare stable service names with TnlConfigForServices before generating" }
    : true
  : never;
export type TnlServices<Config> = Config extends unknown
  ? string extends ServiceNames<Config>
    ? { "declare stable service names with TnlConfigForServices before generating": never }
    : {
        readonly [Name in ServiceNames<Config>]: TnlService<
          Field<Bindings<Config, "local">, Name, Binding<Config, Name>>
        >;
      }
  : never;
type Origins<Values> = {
  readonly [Name in keyof Values]: DeepReadonly<
    | ({ hostname: string; url: `https://${string}` } & Pick<
        NonNullable<Values[Name]>,
        Extract<keyof NonNullable<Values[Name]>, "service" | "path" | "methods">
      >)
    | (undefined extends Values[Name] ? undefined : never)
  >;
};
export type TnlProjectFromConfig<Config> = Config extends unknown
  ? {
      readonly services: TnlServices<Config>;
    } & {
      readonly [Key in keyof Config as Key extends "aliases" | "webhooks" ? Key : never]: Origins<
        Config[Key]
      >;
    } & {
      readonly [Key in keyof Config as Key extends "workloads" ? Key : never]: DeepReadonly<
        Config[Key]
      >;
    } & {
      readonly [Key in keyof Config as Key extends "oauth" ? Key : never]:
        | { readonly hostname: string; readonly url: `https://${string}` }
        | undefined;
    }
  : never;
