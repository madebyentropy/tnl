import type { ServiceFacts, TnlConnectionRegistry } from "../../project.js";
import type { FetchHandler } from "../publisher/fetch_types.js";
import type {
  NamedPublicationOptions,
  Publication,
  TemporaryPublicationOptions,
} from "../publisher/publication.js";
import type { LocalHTTPServer } from "../publisher/register.js";
import { nativePublisherOperation, type Publisher } from "../publisher/native_publisher.js";
import { TnlError } from "../../errors.js";
import {
  createClient,
  type Deployment as NativeOwner,
  type LocalConnectionRegistry,
} from "./client.js";
import type {
  Deployment,
  DeploymentOptions,
  Publish,
  ServiceDriver,
  ServiceNames,
} from "./deployment_types.js";
import { deploymentHandles } from "./operation_handles.js";
import type { ConnectOptions } from "./selection.js";

type NativeRegistry = TnlConnectionRegistry | LocalConnectionRegistry;
const owners = deploymentHandles<NativeOwner<ServiceFacts, boolean>>();

export interface NativePublish<Server> extends Publish<LocalConnectionRegistry, Server, true> {
  (
    owner: Publisher,
    name: string,
    target: FetchHandler | Server,
    options?: NamedPublicationOptions,
  ): Promise<Publication>;
}

export function deployment<
  const Name extends string,
  const Services extends ServiceFacts = Record<never, never>,
>(name: Name, options: DeploymentOptions<Services>) {
  const owner = createClient(options).deployment(name);
  return owners.handle<
    Services,
    Name extends "local" ? LocalConnectionRegistry : TnlConnectionRegistry,
    Name extends "local" ? true : false
  >(owner as NativeOwner<ServiceFacts, boolean>);
}

export async function connect<
  Services extends ServiceFacts,
  Registry extends NativeRegistry,
  Name extends ServiceNames<Services>,
>(
  owner: Deployment<Services, Registry>,
  name: Name,
  options?: ConnectOptions,
): Promise<Registry[Services[Name]["protocol"]]> {
  return owners.get(owner).connect(name, options) as Promise<Registry[Services[Name]["protocol"]]>;
}

export function client<
  Services extends ServiceFacts,
  Registry extends NativeRegistry,
  Name extends ServiceNames<Services>,
  Client,
>(
  owner: Deployment<Services, Registry>,
  name: Name,
  driver: ServiceDriver<Services[Name]["protocol"], Registry[Services[Name]["protocol"]], Client>,
  options?: ConnectOptions,
) {
  return owners.get(owner).client(
    name,
    {
      ...(driver.protocol === undefined ? {} : { protocol: driver.protocol }),
      create: (connection) => driver.create(connection as Registry[Services[Name]["protocol"]]),
      close: driver.close,
      ...(driver.drain === undefined ? {} : { drain: driver.drain }),
    },
    options,
  );
}

export async function publishNative(
  owner: object,
  first: string | FetchHandler | LocalHTTPServer,
  second?: FetchHandler | LocalHTTPServer | TemporaryPublicationOptions,
  third?: NamedPublicationOptions,
) {
  const learned = nativePublisherOperation(owner);
  if (learned !== undefined) {
    if (typeof first !== "string" || second === undefined)
      throw new TnlError("sdk.configuration_invalid");
    return learned(first, second as FetchHandler | LocalHTTPServer, third);
  }
  const runtime = owners.get(owner);
  return typeof first === "string"
    ? runtime.publish(first, second as FetchHandler | LocalHTTPServer, third)
    : runtime.publish(first, second as TemporaryPublicationOptions | undefined);
}
