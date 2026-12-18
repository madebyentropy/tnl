import connector from "./wasm/connector.wasm";
import type { TnlStreamConnectionRegistry } from "./project.js";
import type { Connect, DriverClient } from "./internal/connector/deployment_types.js";
import type { ConnectOptions } from "./internal/connector/selection.js";
import { portableOperation } from "./internal/connector/portable_operations.js";
import { loadWasm } from "./internal/connector/wasm_loader.js";
import { createCloudflareIngress } from "./internal/ingress_cloudflare.js";

export * from "./index.js";
export const tnl = Object.freeze({ ingress: createCloudflareIngress() });
export {
  portableDeployment as deployment,
  portableDeployment as environment,
} from "./internal/connector/portable_operations.js";
export { TnlPublisher } from "./internal/portable/cloudflare-publisher.js";
export type { AppAuthorization } from "./internal/portable/publisher.js";
export { publisher, publish } from "./internal/portable/cloudflare-publisher-client.js";
export type {
  WorkerPublication,
  WorkerPublicationTarget,
  WorkerPublisher,
  WorkerPublisherOptions,
} from "./internal/portable/cloudflare-publisher-client.js";

// workerd supplies the compiled module through the static import. the default
// bundle can include both capabilities, but the connector starts only its
// own instance and joins it at deployment.close().
const loadConnector = () => loadWasm(connector);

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
