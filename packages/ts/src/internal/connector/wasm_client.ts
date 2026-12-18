import * as z from "zod";
import { TnlError } from "../../errors.js";
import type {
  TnlClientFactory,
  TnlFetch,
  TnlStreamConnectionRegistry,
  TnlTLSStream,
  ServiceFacts,
} from "../../project.js";
import { hostnameSchema, protocolSchema, serviceNameSchema } from "../values.js";
import { handoffSchema } from "./handoff.js";
import { publisherSchema, selectPublisher, type ConnectOptions } from "./selection.js";
import { clientFactory } from "./client_factory.js";
import type { WasmRuntime } from "./wasm_loader.js";
import type {
  DeploymentOptions,
  ServiceDriver,
  ServiceNames as Names,
} from "./deployment_types.js";
import { pathSelectionSchema, type PathSelection } from "../path_selection.js";
import type { WasmConnection, WasmDeployment } from "./wasm_abi.js";
import { isWasmByteStream, wasmStream } from "./wasm_stream.js";
import {
  connectorResourcesSchema,
  connectorResourceSelection,
  type ConnectorResources,
} from "../runtime_resources.js";

interface Closable {
  close(): Promise<unknown>;
}
function isClosable(value: unknown): value is Closable {
  return (
    typeof value === "object" &&
    value !== null &&
    "close" in value &&
    typeof value.close === "function"
  );
}

type Connection<
  Services extends ServiceFacts,
  Name extends Names<Services>,
> = TnlStreamConnectionRegistry[Services[Name]["protocol"]];

/** deployment handles own isolated go runtimes and load them on demand. */
export interface StreamDeployment<Services extends ServiceFacts> {
  connect<Name extends Names<Services>>(
    name: Name,
    options?: ConnectOptions,
  ): Promise<Connection<Services, Name>>;
  client<Name extends Names<Services>, Client>(
    name: Name,
    options: ServiceDriver<Services[Name]["protocol"], Connection<Services, Name>, Client>,
    selection?: ConnectOptions,
  ): TnlClientFactory<Client>;
  close(): Promise<void>;
}

export type StreamClientOptions<Services extends ServiceFacts> = {
  readonly pathSelection?: PathSelection;
  readonly connectorResources?: ConnectorResources;
  readonly controlUrl?: string;
} & (
  | (DeploymentOptions<Services> & { readonly workload?: never })
  | {
      readonly project: string;
      readonly services: Services;
      readonly token?: never;
      readonly workload: PortableWorkloadOptions;
    }
);

export interface PortableWorkloadOptions {
  readonly name: string;
  readonly sourceFingerprint: string;
  /** return a fresh assertion when called, and stop pending I/O when aborted. */
  readonly assertion: (signal: AbortSignal) => string | PromiseLike<string>;
}

const optionsSchema = z
  .strictObject({
    pathSelection: pathSelectionSchema.exactOptional(),
    project: z
      .string()
      .regex(/^[^/]+\/[^/]+$/)
      .exactOptional(),
    token: z
      .string()
      .min(1)
      .max(32 << 10)
      .exactOptional(),
    services: z
      .record(serviceNameSchema, z.strictObject({ protocol: protocolSchema }))
      .exactOptional(),
    connectorResources: connectorResourcesSchema.exactOptional(),
    controlUrl: z.string().min(1).max(1024).exactOptional(),
    workload: z
      .strictObject({
        name: serviceNameSchema,
        sourceFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
        assertion: z.custom<PortableWorkloadOptions["assertion"]>(
          (value) => typeof value === "function",
        ),
      })
      .exactOptional(),
  })
  .refine((value) =>
    value.workload === undefined
      ? value.services !== undefined || value.project !== undefined
      : value.project !== undefined &&
        value.token === undefined &&
        value.services !== undefined &&
        Object.keys(value.services).length > 0,
  );
const metadataSchema = z.strictObject({
  key: z.string().min(1).max(4096),
  publisher: publisherSchema.exactOptional(),
  handoff: handoffSchema.exactOptional(),
  protocol: protocolSchema,
  hostname: hostnameSchema,
});

function isDeployment(value: unknown): value is WasmDeployment {
  return (
    typeof value === "object" &&
    value !== null &&
    "connect" in value &&
    typeof value.connect === "function" &&
    "close" in value &&
    typeof value.close === "function"
  );
}
function isConnection(value: unknown): value is WasmConnection {
  return (
    typeof value === "object" &&
    value !== null &&
    "metadata" in value &&
    "open" in value &&
    typeof value.open === "function" &&
    "fetch" in value &&
    typeof value.fetch === "function" &&
    "close" in value &&
    typeof value.close === "function"
  );
}

function bridgeError(error: unknown): TnlError {
  // arbitrary go/host errors can contain a credential or response body. neither
  // their message nor their cause is part of the public binding error.
  if (typeof error === "object" && error !== null && "code" in error) {
    switch (error.code) {
      case "sdk.authentication_required":
      case "sdk.workload_assertion_unavailable":
      case "sdk.configuration_invalid":
      case "sdk.connection_unavailable":
      case "sdk.client_capacity":
      case "sdk.cleanup_failed":
      case "sdk.wasm_invalid":
      case "sdk.wasm_unavailable":
        return new TnlError(error.code);
    }
  }
  return new TnlError("sdk.connection_unavailable");
}

function throwFailures(results: PromiseSettledResult<unknown>[], ignored?: unknown): void {
  const errors = [
    ...new Set(
      results.flatMap((result) =>
        result.status === "rejected" && result.reason !== ignored ? [result.reason as unknown] : [],
      ),
    ),
  ];
  if (errors.length === 1) throw errors[0];
  if (errors.length > 1) throw new AggregateError(errors, "deployment cleanup failed");
}

/**
 * explicit portable credentials or a request-scoped workload assertion.
 * no process environment, filesystem, installed owner, or local discovery.
 */
export function createStreamClient<const Services extends ServiceFacts = Record<never, never>>(
  options: StreamClientOptions<Services>,
  loadRuntime: () => Promise<WasmRuntime>,
) {
  const parsed = optionsSchema.safeParse(options);
  if (!parsed.success) throw new TnlError("sdk.configuration_invalid");
  const { project, token, workload, controlUrl, connectorResources, pathSelection } = parsed.data;
  const protocols = new Map(
    Object.entries(parsed.data.services ?? {}).map(([name, service]) => [name, service.protocol]),
  );
  return Object.freeze({
    deployment(name: string): StreamDeployment<Services> {
      if (name === "local") throw new TnlError("sdk.capability_unsupported");
      if (
        (!serviceNameSchema.safeParse(name).success && !/^dpl_[A-Za-z0-9]{22}$/.test(name)) ||
        project === undefined ||
        (token === undefined && workload === undefined)
      )
        throw new TnlError("sdk.configuration_invalid");
      const selectedProject = project;
      const credential = token;
      const closedError = new TnlError("sdk.client_closed");
      const lifetime = new AbortController();
      const pending = new Set<Promise<unknown>>();
      const factories = new Set<{ close(): Promise<void> }>();
      const connections = new Set<Closable>();
      const invalidStreams = new Set<Closable>();
      const streams = new Set<TnlTLSStream>();
      let runtime: WasmRuntime | undefined;
      let backend: Closable | undefined;
      let loading: Promise<WasmDeployment> | undefined;
      let closed = false;
      let closing: Promise<void> | undefined;
      let backendClosed = false;

      function track<Value>(work: Promise<Value>): Promise<Value> {
        pending.add(work);
        void work.then(
          () => pending.delete(work),
          () => pending.delete(work),
        );
        return work;
      }
      function validate(service: string) {
        if (closed) throw closedError;
        const protocol = protocols.get(service);
        if (protocol === undefined) throw new TnlError("sdk.configuration_invalid");
        return protocol;
      }
      function selected(): Promise<WasmDeployment> {
        loading ??= (async () => {
          runtime = await loadRuntime();
          if (closed) throw closedError;
          if (typeof runtime.bridge.createDeployment !== "function")
            throw new TnlError("sdk.wasm_invalid");
          const value = await runtime.bridge.createDeployment(
            // registered keys select their approved services. workload
            // exchange requests the exact set of selected names.
            {
              project: selectedProject,
              ...(pathSelection === undefined ? {} : { pathSelection }),
              ...(connectorResources === undefined
                ? {}
                : { resources: connectorResourceSelection(connectorResources) }),
              name,
              ...(controlUrl === undefined ? {} : { controlUrl }),
              ...(credential === undefined ? {} : { credential }),
              ...(workload === undefined
                ? { services: [] }
                : {
                    workload: {
                      name: workload.name,
                      sourceFingerprint: workload.sourceFingerprint,
                    },
                    services: [...protocols.keys()],
                  }),
            },
            {
              fetch: globalThis.fetch.bind(globalThis),
              WebSocket: globalThis.WebSocket,
              ...(workload === undefined
                ? {}
                : {
                    assertion: async (signal: AbortSignal) => workload.assertion(signal),
                  }),
            },
            lifetime.signal,
          );
          if (isClosable(value)) backend = value;
          if (!isDeployment(value)) throw new TnlError("sdk.wasm_invalid");
          if (closed) throw closedError;
          return value;
        })().catch((error: unknown) => {
          if (error === closedError) throw error;
          if (error instanceof TnlError) throw new TnlError(error.code);
          if (error instanceof Error && error.name === "AbortError")
            throw new DOMException("connector operation canceled", "AbortError");
          throw bridgeError(error);
        });
        return loading;
      }
      function operationError(error: unknown, signal: AbortSignal): Error {
        if (error === closedError) return closedError;
        if (
          signal.aborted &&
          (error === undefined || (error instanceof Error && error.name === "AbortError"))
        ) {
          if (closed) return closedError;
          return new DOMException("connector operation canceled", "AbortError");
        }
        // a concurrent stop must not erase an independent operation/cleanup
        // failure. go marks cancellation with AbortError, not arbitrary text.
        return bridgeError(error);
      }
      function settings(raw: WasmConnection, metadata: z.output<typeof metadataSchema>) {
        const origin: `https://${string}` = `https://${metadata.hostname}`;
        const open = (options?: Readonly<{ signal?: AbortSignal }>) => {
          if (closed) return Promise.reject(closedError);
          if (streams.size + invalidStreams.size + pending.size >= 64)
            return Promise.reject(new TnlError("sdk.client_capacity"));
          const signal =
            options?.signal === undefined
              ? lifetime.signal
              : AbortSignal.any([lifetime.signal, options.signal]);
          return track(
            (async () => {
              signal.throwIfAborted();
              const value = await raw.open(signal);
              if (!isWasmByteStream(value)) {
                if (isClosable(value)) invalidStreams.add(value);
                throw new TnlError("sdk.wasm_invalid");
              }
              const stream = wasmStream(value, signal, () => streams.delete(stream));
              streams.add(stream);
              if (signal.aborted) {
                await stream.close();
                throw operationError(undefined, signal);
              }
              if (metadata.protocol !== "tcp" && metadata.protocol !== "mysql")
                await stream.startTls();
              return stream;
            })().catch((error: unknown) => {
              throw operationError(error, signal);
            }),
          );
        };
        const fetch: TnlFetch = (input, init) => {
          if (closed) return Promise.reject(closedError);
          if (pending.size >= 64) return Promise.reject(new TnlError("sdk.client_capacity"));
          return track(
            (async () => {
              let request: Request;
              try {
                const requestOptions: RequestInit & { duplex?: "half" } = {
                  ...init,
                  ...(init?.body instanceof ReadableStream ? { duplex: "half" } : {}),
                };
                request = new Request(
                  input instanceof Request ? input : new URL(input.toString(), origin),
                  requestOptions,
                );
              } catch {
                throw new TnlError("sdk.configuration_invalid");
              }
              const url = new URL(request.url);
              if (url.origin !== origin || url.username !== "" || url.password !== "") {
                const rejected = new TnlError("sdk.configuration_invalid");
                try {
                  await request.body?.cancel();
                } catch {
                  throw new AggregateError(
                    [rejected, new TnlError("sdk.cleanup_failed")],
                    "request setup and cleanup failed",
                  );
                }
                throw rejected;
              }
              const signal = AbortSignal.any([lifetime.signal, request.signal]);
              try {
                signal.throwIfAborted();
                const value = await raw.fetch(
                  new Request(request, { signal, redirect: "manual" }),
                  signal,
                );
                if (!(value instanceof Response)) throw new TnlError("sdk.wasm_invalid");
                return value;
              } catch (error) {
                throw operationError(error, signal);
              }
            })(),
          );
        };
        switch (metadata.protocol) {
          case "http":
            return Object.freeze({ url: origin, fetch, open });
          case "kubernetes":
            return Object.freeze({ server: origin, fetch, open });
          default:
            return Object.freeze({ open });
        }
      }
      function acquire<Name extends Names<Services>>(service: Name, publisher?: string) {
        const protocol = validate(service);
        if (pending.size >= 64) throw new TnlError("sdk.client_capacity");
        return track(
          (async () => {
            try {
              const owner = await selected();
              const value = await (publisher === undefined
                ? owner.connect(service, lifetime.signal)
                : owner.connect(service, lifetime.signal, publisher));
              if (isClosable(value)) connections.add(value);
              if (!isConnection(value)) throw new TnlError("sdk.wasm_invalid");
              if (connections.size > 64) {
                try {
                  await value.close();
                  connections.delete(value);
                } catch {
                  throw new TnlError("sdk.cleanup_failed");
                }
                throw new TnlError("sdk.client_capacity");
              }
              const metadata = metadataSchema.safeParse(value.metadata);
              if (
                !metadata.success ||
                metadata.data.protocol !== protocol ||
                metadata.data.publisher !== publisher
              )
                throw new TnlError("sdk.wasm_invalid");
              if (closed) throw closedError;
              // metadata was validated against both the bridge schema and this
              // exact declared name/protocol before the generic indexed result.
              return {
                key: metadata.data.key,
                ...(metadata.data.handoff === undefined ? {} : { handoff: metadata.data.handoff }),
                connection: settings(value, metadata.data) as Connection<Services, Name>,
              };
            } catch (error) {
              throw operationError(error, lifetime.signal);
            }
          })(),
        );
      }
      return Object.freeze({
        async connect<Name extends Names<Services>>(service: Name, options?: ConnectOptions) {
          return (await acquire(service, selectPublisher(options))).connection;
        },
        client<Name extends Names<Services>, Client>(
          service: Name,
          driver: ServiceDriver<Services[Name]["protocol"], Connection<Services, Name>, Client>,
          options?: ConnectOptions,
        ) {
          const protocol = validate(service);
          if (driver?.protocol !== undefined && driver.protocol !== protocol)
            throw new TnlError("sdk.configuration_invalid");
          if (factories.size >= 64) throw new TnlError("sdk.client_capacity");
          const publisher = selectPublisher(options);
          const factory = clientFactory(() => acquire(service, publisher), driver);
          const close = factory.close.bind(factory);
          factory.close = async () => {
            await close();
            factories.delete(factory);
          };
          factories.add(factory);
          return factory;
        },
        close(): Promise<void> {
          closed = true;
          lifetime.abort(closedError);
          closing ??= (async () => {
            const joining = [...pending];
            // stop established streams immediately, including those held by a
            // driver whose own close is still waiting on a blocked read.
            const stopped = [...streams].map((stream) => stream.close());
            const joined = await Promise.allSettled(joining);
            const resourceResults = await Promise.allSettled([
              ...stopped,
              ...[...streams].map((stream) => stream.close()),
              ...[...factories].map(async (factory) => {
                await factory.close();
                factories.delete(factory);
              }),
              ...[...connections].map(async (connection) => {
                try {
                  await connection.close();
                  connections.delete(connection);
                } catch {
                  throw new TnlError("sdk.cleanup_failed");
                }
              }),
              ...[...invalidStreams].map(async (stream) => {
                try {
                  await stream.close();
                  invalidStreams.delete(stream);
                } catch {
                  throw new TnlError("sdk.cleanup_failed");
                }
              }),
            ]);
            if (backend !== undefined && !backendClosed) {
              try {
                await backend.close();
                backendClosed = true;
              } catch {
                resourceResults.push({
                  status: "rejected",
                  reason: new TnlError("sdk.cleanup_failed"),
                });
              }
            }
            const results = [...joined, ...resourceResults];
            // failed connector/driver closes retain live callbacks for retry.
            const ownersClosed = results.every(
              (result) => result.status === "fulfilled" || result.reason === closedError,
            );
            if (
              ownersClosed &&
              runtime !== undefined &&
              backendClosed === (backend !== undefined)
            ) {
              try {
                await runtime.bridge.close();
                await runtime.exited;
                runtime = undefined;
              } catch {
                throw new TnlError("sdk.cleanup_failed");
              }
            }
            throwFailures(results, closedError);
          })().finally(() => {
            closing = undefined;
          });
          return closing;
        },
      });
    },
  });
}
