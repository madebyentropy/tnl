import * as z from "zod";
import { TnlError } from "../../errors.js";
import { pathSelectionSchema, type PathSelection } from "../path_selection.js";
import type { loadWasm } from "../connector/wasm_loader.js";
import type { WasmPublisherHost } from "../connector/wasm_abi.js";
import type { FetchHandler } from "../publisher/fetch_types.js";
import type { NamedPublicationOptions, Publication } from "../publisher/publication.js";
import { httpsOriginSchema, serviceNameSchema } from "../values.js";
import { publisherEnvironmentSchema, publisherProjectSchema } from "../publisher_selection.js";
import {
  publisherResourcesSchema,
  publisherResourceSelection,
  type PublisherResources,
} from "../runtime_resources.js";
import { createBrowserPublisherStorage } from "./storage-browser.js";
import { createPublisherStorageHost } from "./storage-host.js";
import type { PublisherStorage } from "./storage.js";
import {
  portablePublicationOptions,
  publicationError,
  publishPortable,
  type PortablePublication,
} from "./publication.js";

export interface AppAuthorization {
  readonly project: string;
  readonly environment: string;
  readonly controlUrl: string;
  /** public installation reference from the paired host. */
  readonly reference: string;
  /** forward each signed registration to the app's authenticated backend. */
  readonly authorize: (registration: string, signal: AbortSignal) => Promise<string>;
}

export interface PublisherOptions extends AppAuthorization {
  readonly pathSelection?: PathSelection;
  readonly resources?: PublisherResources;
  readonly publisherStorage?: PublisherStorage;
  readonly signal?: AbortSignal;
}

export interface Publisher {
  readonly closed: boolean;
  readonly publisherIdentityID: string;
  readonly environmentID: string;
  readonly controlUrl: string;
  publish(
    name: string,
    handler: FetchHandler,
    options?: NamedPublicationOptions,
  ): Promise<Publication>;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

interface RawPublisher {
  readonly publisherIdentityID: string;
  readonly environmentID: string;
  readonly controlUrl: string;
  readonly closed: Promise<unknown>;
  publish(optionsJSON: string, host: WasmPublisherHost): Promise<unknown>;
  close(): Promise<unknown>;
}

function isPublisher(value: unknown, controlUrl: string): value is RawPublisher {
  return (
    typeof value === "object" &&
    value !== null &&
    "publisherIdentityID" in value &&
    typeof value.publisherIdentityID === "string" &&
    /^pub_[A-Za-z0-9]{22}$/.test(value.publisherIdentityID) &&
    "environmentID" in value &&
    typeof value.environmentID === "string" &&
    /^dpl_[A-Za-z0-9]{22}$/.test(value.environmentID) &&
    "controlUrl" in value &&
    value.controlUrl === controlUrl &&
    "closed" in value &&
    value.closed instanceof Promise &&
    "publish" in value &&
    typeof value.publish === "function" &&
    "close" in value &&
    typeof value.close === "function"
  );
}

export const appSelectionSchema = z.strictObject({
  project: publisherProjectSchema,
  environment: publisherEnvironmentSchema,
  controlUrl: httpsOriginSchema.refine((value) => value.length <= 2048),
  reference: z.string().regex(/^setup_[A-Za-z0-9]{22}$/),
});
const publisherSchema = appSelectionSchema.extend({
  pathSelection: pathSelectionSchema.exactOptional(),
  resources: publisherResourcesSchema.exactOptional(),
  authorize: z.custom<AppAuthorization["authorize"]>((value) => typeof value === "function"),
  publisherStorage: z
    .custom<PublisherStorage>(
      (v) =>
        typeof v === "object" &&
        v !== null &&
        "get" in v &&
        typeof v.get === "function" &&
        "put" in v &&
        typeof v.put === "function" &&
        "sync" in v &&
        typeof v.sync === "function" &&
        "withLock" in v &&
        typeof v.withLock === "function",
    )
    .exactOptional(),
  signal: z.instanceof(AbortSignal).exactOptional(),
});

const owners = new WeakSet<object>();

export function isPublisherOwner(owner: object): owner is Publisher {
  return owners.has(owner);
}

// only certificate records outlive this runtime. the go process owns the
// signing key until every run and assignment watch has joined.
export async function openPortablePublisher(
  options: PublisherOptions,
  loadPublisher: () => ReturnType<typeof loadWasm>,
): Promise<Publisher> {
  const parsed = publisherSchema.safeParse(options);
  if (!parsed.success) throw new TnlError("sdk.configuration_invalid");
  const selected = parsed.data;
  const lifetime = new AbortController();
  const signal =
    selected.signal === undefined
      ? lifetime.signal
      : AbortSignal.any([lifetime.signal, selected.signal]);
  signal.throwIfAborted();
  let ownedStorage: ReturnType<typeof createBrowserPublisherStorage> | undefined;
  const storage = createPublisherStorageHost(
    selected.publisherStorage ?? (ownedStorage = createBrowserPublisherStorage()),
  );
  let runtime: Awaited<ReturnType<typeof loadWasm>> | undefined;
  let raw: RawPublisher | undefined;
  let invalid: { close(): Promise<unknown> } | undefined;
  let closed = false;
  let closing: Promise<void> | undefined;
  const pending = new Set<Promise<unknown>>();
  const publications = new Set<PortablePublication>();
  const close = (): Promise<void> => {
    closed = true;
    signal.removeEventListener("abort", aborted);
    lifetime.abort();
    closing ??= (async () => {
      const stopping = [...publications];
      const results = await Promise.allSettled([...pending, ...stopping.map((p) => p.close())]);
      const alreadyStopping = new Set(stopping);
      results.push(
        ...(await Promise.allSettled(
          [...publications].filter((p) => !alreadyStopping.has(p)).map((p) => p.close()),
        )),
      );
      const owner = raw ?? invalid;
      if (owner !== undefined)
        results.push(...(await Promise.allSettled([Promise.resolve().then(() => owner.close())])));
      if (runtime !== undefined) {
        const current = runtime;
        results.push(
          ...(await Promise.allSettled([
            Promise.resolve().then(() => current.bridge.close()),
            current.exited,
          ])),
        );
      }
      if (ownedStorage !== undefined) {
        try {
          await ownedStorage.close();
        } catch {
          results.push({
            status: "rejected",
            reason: new TnlError("sdk.publication_cleanup_failed"),
          });
        }
      }
      const errors = results.flatMap((r) =>
        r.status === "rejected" && !(r.reason instanceof Error && r.reason.name === "AbortError")
          ? [publicationError(r.reason, "sdk.publication_cleanup_failed")]
          : [],
      );
      if (errors.length > 0) throw new AggregateError(errors, "publisher cleanup failed");
    })();
    return closing;
  };
  const aborted = () => {
    void close().catch(() => {});
  };
  try {
    runtime = await loadPublisher();
    signal.throwIfAborted();
    if (typeof runtime.bridge.openPublisher !== "function") throw new TnlError("sdk.wasm_invalid");
    const value = await runtime.bridge.openPublisher(
      JSON.stringify({
        project: selected.project,
        environment: selected.environment,
        control_url: selected.controlUrl,
        reference: selected.reference,
        ...(selected.pathSelection === undefined ? {} : { path_selection: selected.pathSelection }),
      }),
      {
        storage,
        controlFetch: globalThis.fetch.bind(globalThis),
        signal,
        async authorize(request, attempt) {
          const reply = await selected.authorize(request, AbortSignal.any([signal, attempt]));
          if (typeof reply !== "string" || reply.length > 16_384)
            throw new TnlError("sdk.response_invalid");
          return reply;
        },
      },
    );
    if (!isPublisher(value, selected.controlUrl)) {
      if (
        typeof value === "object" &&
        value !== null &&
        "close" in value &&
        typeof value.close === "function"
      ) {
        const closeInvalid = value.close.bind(value);
        invalid = { close: async () => closeInvalid() };
      }
      throw new TnlError("sdk.wasm_invalid");
    }
    raw = value;
    const owner = value;
    signal.throwIfAborted();
    signal.addEventListener("abort", aborted, { once: true });
    void owner.closed.then(aborted, aborted);
    const handle: Publisher = Object.freeze({
      get closed() {
        return closed;
      },
      publisherIdentityID: raw.publisherIdentityID,
      environmentID: raw.environmentID,
      controlUrl: raw.controlUrl,
      async publish(
        name: string,
        handler: FetchHandler,
        options: NamedPublicationOptions = {},
      ): Promise<Publication> {
        if (closed) throw new TnlError("sdk.client_closed");
        if (!serviceNameSchema.safeParse(name).success || typeof handler !== "function")
          throw new TnlError("sdk.configuration_invalid");
        if (pending.size + publications.size >= 32) throw new TnlError("sdk.client_capacity");
        const parsed = portablePublicationOptions(options, true);
        const work = publishPortable({
          bridge: owner,
          selection: {
            service: name,
            ...(selected.resources === undefined
              ? {}
              : { resources: publisherResourceSelection(selected.resources) }),
          },
          handler,
          storage,
          signal: parsed.signal === undefined ? signal : AbortSignal.any([signal, parsed.signal]),
          certificate: parsed.certificate,
          onDiagnostic: parsed.onDiagnostic,
          retain: (p) => publications.add(p),
          release: (p) => publications.delete(p),
        });
        pending.add(work);
        void work.then(
          () => pending.delete(work),
          () => pending.delete(work),
        );
        return work;
      },
      close,
      [Symbol.asyncDispose]: close,
    });
    owners.add(handle);
    return handle;
  } catch (error) {
    const failure = publicationError(error);
    try {
      await close();
    } catch (cleanup) {
      throw new AggregateError([failure, cleanup], "publisher setup and cleanup failed");
    }
    throw failure;
  }
}
