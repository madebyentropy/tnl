import { TnlError } from "../../errors.js";
import type { ServiceFacts, TnlStreamConnectionRegistry } from "../../project.js";
import type { Deployment } from "./deployment_types.js";
import { deploymentHandles } from "./operation_handles.js";
import {
  createStreamClient,
  type StreamClientOptions,
  type StreamDeployment,
} from "./wasm_client.js";
import type { WasmRuntime } from "./wasm_loader.js";

export type PortableDeployment<Services extends ServiceFacts> = Deployment<
  Services,
  TnlStreamConnectionRegistry
>;

type Loader = () => Promise<WasmRuntime>;
const owners = deploymentHandles<
  StreamDeployment<ServiceFacts> & {
    use(loader: Loader): void;
  }
>();

export function portableDeployment<const Services extends ServiceFacts = Record<never, never>>(
  name: string,
  options: StreamClientOptions<Services>,
): PortableDeployment<Services> {
  let load: Loader | undefined;
  const owner = createStreamClient(options, () => {
    if (load === undefined) throw new TnlError("sdk.capability_unsupported");
    return load();
  }).deployment(name);
  return owners.handle({
    ...(owner as StreamDeployment<ServiceFacts>),
    use(loader) {
      load ??= loader;
    },
  });
}

export function portableOperation(owner: object, load: Loader) {
  const operations = owners.get(owner);
  operations.use(load);
  return operations;
}
