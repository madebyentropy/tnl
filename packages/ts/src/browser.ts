import { parseRuntimePayload } from "./internal/project/runtime.js";
import { TnlError } from "./errors.js";
import { ingress } from "./internal/ingress.js";
import { serviceMetadata } from "./internal/project/service_metadata.js";
import type { TnlRuntime } from "./internal/project/native_runtime.js";
import type { TnlStreamConnectionRegistry } from "./project.js";
import type { Connect, DriverClient } from "./internal/connector/deployment_types.js";
import type { ConnectOptions } from "./internal/connector/selection.js";
import type { FetchHandler } from "./internal/publisher/fetch_types.js";
import type { NamedPublicationOptions } from "./internal/publisher/publication.js";
import { portableOperation } from "./internal/connector/portable_operations.js";
import { loadWasm } from "./internal/connector/wasm_loader.js";
import {
  openPortablePublisher,
  isPublisherOwner,
  type Publisher,
  type PublisherOptions,
} from "./internal/portable/publisher.js";

export * from "./index.js";
export {
  portableDeployment as deployment,
  portableDeployment as environment,
} from "./internal/connector/portable_operations.js";
export { createBrowserPublisherStorage } from "./internal/portable/storage-browser.js";
export type {
  Publisher,
  PublisherOptions,
  AppAuthorization,
} from "./internal/portable/publisher.js";
export {
  PublisherStorageError,
  type PublisherStorage,
  type PublisherStorageErrorCode,
} from "./internal/portable/storage.js";

// resolve each asset in its operation's loader so connecting does not fetch
// or instantiate the publisher.
const loadConnector = () => loadWasm(new URL("./wasm/connector.wasm", import.meta.url));
const loadPublisher = () => loadWasm(new URL("./wasm/publisher.wasm", import.meta.url));

export function publisher(options: PublisherOptions) {
  return openPortablePublisher(options, loadPublisher);
}

export const connect = ((owner: object, name: string, options?: ConnectOptions) =>
  portableOperation(owner, loadConnector).connect(
    name,
    options,
  )) as Connect<TnlStreamConnectionRegistry>;

export const client: DriverClient<TnlStreamConnectionRegistry> = (owner, name, driver, options) =>
  portableOperation(owner, loadConnector).client(
    name,
    {
      ...(driver.protocol === undefined ? {} : { protocol: driver.protocol }),
      create: (connection) => driver.create(connection as Parameters<typeof driver.create>[0]),
      close: driver.close,
      ...(driver.drain === undefined ? {} : { drain: driver.drain }),
    },
    options,
  );

export async function publish(
  owner: Publisher,
  name: string,
  handler: FetchHandler,
  options?: NamedPublicationOptions,
) {
  if (!isPublisherOwner(owner)) throw new TnlError("sdk.configuration_invalid");
  return owner.publish(name, handler, options);
}

declare const process: { readonly env?: { readonly TNL_PROJECT_RUNTIME?: string } } | undefined;

const runtime = parseRuntimePayload(
  typeof process === "undefined" ? undefined : process.env?.TNL_PROJECT_RUNTIME,
);

/** Browser-safe project metadata; listener registration is server-only. */
export const tnl = Object.freeze({
  ingress,
  ...runtime,
  get services() {
    return serviceMetadata(runtime);
  },
  port: 3000,
  dev: runtime?.dev ?? false,
}) as Omit<TnlRuntime, "prepare">;
