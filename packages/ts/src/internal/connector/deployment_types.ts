import type { ServiceFacts, TnlClientFactory, TnlClientOptions } from "../../project.js";
import type { FetchHandler } from "../publisher/fetch_types.js";
import type { PathSelection } from "../path_selection.js";
import type { ConnectOptions } from "./selection.js";
import type {
  NamedPublicationOptions,
  Publication,
  TemporaryPublicationOptions,
} from "../publisher/publication.js";

export interface DeploymentOptions<Services extends ServiceFacts> {
  readonly project?: string;
  readonly token?: string;
  readonly services?: Services;
  readonly pathSelection?: PathSelection;
}

export type ServiceNames<Services extends ServiceFacts> = keyof Services & string;
// several protocols expose structurally identical streams. an adapter can
// narrow the service it accepts without changing custom client callbacks.
export type ServiceDriver<Protocol, Connection, Client> = TnlClientOptions<Connection, Client> & {
  readonly protocol?: Protocol;
};
export type HTTPNames<Services extends ServiceFacts> = string extends keyof Services
  ? string
  : keyof Services extends never
    ? string
    : {
        [Name in ServiceNames<Services>]: Services[Name]["protocol"] extends "http" ? Name : never;
      }[ServiceNames<Services>];
declare const deploymentTypes: unique symbol;
export interface Deployment<
  Services extends ServiceFacts,
  Registry,
  Local extends boolean = boolean,
> {
  readonly [deploymentTypes]: {
    readonly services: Services;
    readonly connections: Registry;
    readonly local: Local;
  };
  close(): Promise<void>;
}

export type Connect<Registry> = <
  Services extends ServiceFacts,
  Name extends ServiceNames<Services>,
>(
  owner: Deployment<Services, Registry>,
  name: Name,
  options?: ConnectOptions,
) => Promise<Registry[Services[Name]["protocol"] & keyof Registry]>;

export type DriverClient<Registry> = <
  Services extends ServiceFacts,
  Name extends ServiceNames<Services>,
  Client,
>(
  owner: Deployment<Services, Registry>,
  name: Name,
  driver: ServiceDriver<
    Services[Name]["protocol"],
    Registry[Services[Name]["protocol"] & keyof Registry],
    Client
  >,
  options?: ConnectOptions,
) => TnlClientFactory<Client>;

export interface Publish<Registry, Server = never, Local extends boolean = boolean> {
  <Services extends ServiceFacts>(
    owner: Deployment<Services, Registry, Local>,
    name: HTTPNames<Services>,
    target: FetchHandler | Server,
    options?: NamedPublicationOptions,
  ): Promise<Publication>;
  <Services extends ServiceFacts>(
    owner: Deployment<Services, Registry, Local>,
    target: FetchHandler | Server,
    options?: TemporaryPublicationOptions,
  ): Promise<Publication>;
}
