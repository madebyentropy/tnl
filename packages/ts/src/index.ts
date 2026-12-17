export type * from "./project.js";
export type { PathSelection } from "./internal/path_selection.js";
export type {
  Deployment,
  Deployment as Environment,
  DeploymentOptions,
  DeploymentOptions as EnvironmentOptions,
} from "./internal/connector/deployment_types.js";
export type { ConnectOptions } from "./internal/connector/selection.js";
export type { FetchHandler } from "./internal/publisher/fetch_types.js";
export type { ConnectorResources, PublisherResources } from "./internal/runtime_resources.js";
export type {
  Publication,
  PublicationRun,
  PublicationDiagnostic,
  PublicationDiagnosticObserver,
  NamedPublicationOptions,
  TemporaryPublicationOptions,
  ExportedCertificate,
  ServiceCertificate,
  ServiceCertificateSource,
} from "./internal/publisher/publication.js";
export { TnlError, type TnlErrorCode } from "./errors.js";
export { response } from "./response.js";
export type { IngressOptions, IngressMeasurement } from "./internal/ingress.js";

/** extended by `.tnl/generated/project.d.ts` for all runtime paths. */
export interface TnlProjectConfig {}
