import module from "./wasm/publisher.wasm";
import {
  DurableObjectPublisher,
  type DurableObjectPublisherState,
  type DurableObjectWasmPublisherOptions,
} from "./durable-object.js";
import { openPortablePublisher } from "./internal/portable/publisher.js";
import { loadWasm } from "./internal/connector/wasm_loader.js";

export {
  createDurableObjectPublisherStorage,
  createPublisherStorageHost,
  PublisherStorageError,
} from "./durable-object.js";
export type {
  DurableObjectPublisher,
  DurableObjectPublisherState,
  DurableObjectWasmPublisherOptions,
  DurablePublicationConfiguration,
  PublisherSQLiteStorage,
  PublisherStorage,
  PublisherStorageHost,
  PublisherStorageErrorCode,
} from "./durable-object.js";

/** workerd reuses compiled code, not live runtimes or request-scoped sockets. */
export function durablePublisher(
  state: DurableObjectPublisherState,
  options: DurableObjectWasmPublisherOptions,
): DurableObjectPublisher {
  return new DurableObjectPublisher(state, {
    ...options,
    createPublisher: ({ configuration, storage, authorize, signal }) => {
      const { project, environment, controlUrl, reference, pathSelection } = configuration;
      return openPortablePublisher(
        {
          project,
          environment,
          controlUrl,
          reference,
          authorize,
          signal,
          publisherStorage: storage,
          ...(pathSelection === undefined ? {} : { pathSelection }),
        },
        () => loadWasm(module),
      );
    },
  });
}
