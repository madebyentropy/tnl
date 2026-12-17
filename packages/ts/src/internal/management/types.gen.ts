// generated from contracts/control/public/v1 with @hey-api/openapi-ts; do not edit.

export type ClientOptions = {
  baseUrl: "https://control.example.com" | (string & {});
};

/**
 * Integration settings
 *
 * Choose the infrastructure once for the team. Projects refer to it by name.
 */
export type IntegrationSpec = {
  /**
   * A name unique among the team's active integrations.
   */
  name: string;
  /**
   * Where publishers run.
   */
  provider: "aws" | "host";
  /**
   * Use microvm for on-demand AWS publishers, ecs for warm AWS tasks, or host for a self-managed host.
   */
  compute: "microvm" | "ecs" | "host";
  /**
   * AWS account that owns the infrastructure. Required for AWS. Omit for a host.
   */
  account_id?: string;
  /**
   * AWS region of the infrastructure and its discovered targets. Required for AWS. Omit for a host.
   */
  region?: string;
};

/**
 * Team integration
 *
 * One team's reusable infrastructure registration. Pairing and permission to use it are separate.
 */
export type Integration = {
  /**
   * The stable identity of this registration. A new registration under the same name receives a different ID.
   */
  integration_id: string;
  /**
   * The team that owns the integration.
   */
  team_id: string;
  spec: IntegrationSpec;
  /**
   * Whether the team has approved a verified installation. This does not mean a publisher is running.
   */
  paired: boolean;
  /**
   * Whether the caller's current membership can assign this integration when pushing an environment.
   */
  can_use: boolean;
};

/**
 * Team integrations
 *
 * Up to 100 visible integrations in name order.
 */
export type IntegrationPage = {
  /**
   * Registrations visible to the caller.
   */
  integrations: Array<Integration>;
  /**
   * Pass this value unchanged to read the next page. Omitted on the last page.
   */
  next_cursor?: string;
};

/**
 * Integration publishers
 *
 * Up to 100 current publisher processes in display ID order.
 */
export type IntegrationPublisherPage = {
  /**
   * One observation per publisher process, across all assigned projects.
   */
  publishers: Array<IntegrationPublisherObservation>;
  /**
   * Pass this value unchanged to read the next page. Omitted on the last page.
   */
  next_cursor?: string;
};

/**
 * Publisher process
 *
 * The most recent state known to control for a publisher with a current lease.
 */
export type IntegrationPublisherObservation = {
  /**
   * Display ID of this process. Use it to select this publisher for a connection.
   */
  publisher: string;
  /**
   * `idle` means no services are assigned or the app has no open runs. `preparing` means at least one service is starting. `ready` means all counted services have healthy runs with valid certificates and ready publisher connections.
   *
   * `draining` means a publisher or service run is retiring. `unavailable` means at least one service has stopped or lost readiness.
   */
  state: "idle" | "preparing" | "ready" | "draining" | "unavailable";
  /**
   * Number of assigned targets across environments. For an app publisher, count only the services this process has started and not yet closed.
   */
  services: number;
  /**
   * Number of ready publisher connections to current relays, excluding visitor streams.
   */
  connections: number;
};

/**
 * Verified installation
 *
 * Infrastructure details verified by control for a team administrator to review before approval.
 */
export type IntegrationSetup = {
  spec: IntegrationSpec;
  /**
   * The pending integration to pair. Omitted when the infrastructure was created first.
   */
  integration_id?: string;
  /**
   * The verified installation, such as a CloudFormation stack ARN.
   */
  resource_id: string;
  /**
   * The identity that can run publishers, such as an AWS execution role ARN.
   */
  runtime_identity: string;
  /**
   * The customer-owned Lambda function for on-demand launches. Only present for MicroVMs.
   */
  launcher_arn?: string;
  /**
   * Approval must finish before this time. After expiry the installation must verify again.
   */
  approve_before: string;
  /**
   * AWS ECS service or MicroVM image ARN. Omitted for a host.
   */
  compute_resource?: string;
  /**
   * Immutable AWS role ID. Recreating the role under the same name does not transfer approval.
   */
  runtime_role_id?: string;
};

/**
 * Deployment Target TLS
 *
 * TLS verification settings for the publisher's connection to the target. Use `system` certificate authorities by default, `aws-rds`, or PEM-encoded certificates.
 *
 * `aws-rds` selects the endpoint's regional roots locally and requires its hostname. Reads return the saved CA material. File paths, URLs, and discovery credentials are not accepted.
 */
export type DeploymentTargetTls = {
  /**
   * Use `system`, `aws-rds`, or PEM-encoded CA certificates. File paths and URLs are not accepted.
   */
  ca?: string;
  /**
   * The hostname to verify in the target's TLS certificate. Omit to use the address's hostname.
   */
  hostname?: string;
};

/**
 * Create Deployment Publisher Enrollment Request
 *
 * The services, enrollment capacity, and lifetime approved for new publishers.
 */
export type CreateDeploymentPublisherEnrollmentRequest = {
  /**
   * Existing services to approve. Control saves their IDs and protocols. Later name reuse, new services, or protocol changes do not expand the enrollment.
   */
  services: Array<string>;
  /**
   * Maximum number of publishers that may redeem this enrollment.
   */
  max_members?: number;
  /**
   * Requested or returned lifetime in seconds.
   */
  expires_in?: number;
};

/**
 * Deployment Publisher Enrollment
 *
 * The enrollment key, approved services, capacity, and expiry for this deployment. Deliver the key privately to the publisher. Recovering an enrollment preserves those values; it does not extend or replenish them.
 */
export type DeploymentPublisherEnrollment = {
  /**
   * The ID of the approved publisher enrollment.
   */
  enrollment_id: string;
  /**
   * Private secret used to enroll a publisher signing key.
   */
  enrollment_key: string;
  /**
   * The stable ID of the deployment.
   */
  deployment_id: string;
  /**
   * The time after which this value or permission is no longer valid.
   */
  expires_at: string;
  /**
   * Maximum number of publishers that may redeem this enrollment.
   */
  max_members: number;
  /**
   * The services included in this request or response.
   */
  services: {
    [key: string]: ServiceProtocol;
  };
};

/**
 * Deployment Publisher
 *
 * A deployment publisher and its latest saved observation, retained after revocation. Secrets, signing keys, access tokens, and targets are excluded.
 *
 * Healthy means the publisher acknowledged configuration and has a live lease. It does not prove database login or query readiness.
 */
export type DeploymentPublisher = {
  /**
   * The stable ID of the team.
   */
  team_id: string;
  /**
   * The portable project key derived from its Git origin and configuration path.
   */
  project_key: string;
  /**
   * The stable ID of the deployment.
   */
  deployment_id: string;
  /**
   * The deployment's current configuration key.
   */
  deployment_name: string;
  /**
   * The enrolled publisher identity ID.
   */
  publisher_identity_id: string;
  /**
   * The identifier of the signing or verification key.
   */
  key_id: string;
  /**
   * The configuration revision last reported by the publisher. Encoded as a decimal string. Maximum: `9223372036854775807`. Keep it as a string in JavaScript, or use `BigInt` for arithmetic.
   */
  observed_revision: string;
  /**
   * The currently desired configuration revision, encoded as a decimal string. Maximum: `9223372036854775807`. Keep it as a string in JavaScript, or use `BigInt` for arithmetic.
   */
  current_revision: string;
  /**
   * When this publisher configuration snapshot was recorded.
   */
  snapshot_at: string;
  /**
   * When the publisher last confirmed its installed configuration.
   */
  acknowledged_at?: string;
  /**
   * Whether the publisher reports its assigned work as healthy. This is not a fresh visitor probe.
   */
  healthy: boolean;
  /**
   * When the current lease expires unless it is renewed.
   */
  lease_expires_at?: string;
  runtime?: PublisherRuntimeStatus;
  /**
   * Captured service/protocol approval, not a claim of current reachability. Services added later are not approved.
   */
  services: {
    [key: string]: ServiceProtocol;
  };
  /**
   * When this credential or grant was revoked. Omitted if it has not been revoked.
   */
  revoked_at?: string;
};

/**
 * Deployment Publisher Page
 *
 * A page of publishers belonging to a deployment.
 */
export type DeploymentPublisherPage = {
  /**
   * Publishers included in this page.
   */
  publishers: Array<DeploymentPublisher>;
  /**
   * Pass this value as the cursor for the next page. Omitted when there are no more results.
   */
  next_cursor?: string;
};

/**
 * Deployment Target
 *
 * An explicit target address and optional TLS settings. Kubernetes targets require `tls`; an empty object uses system certificate authorities and the address's hostname.
 */
export type DeploymentTarget = {
  /**
   * Explicit host:port, or an HTTP origin for a declared HTTP service. Does not evaluate local configuration or discover cloud resources.
   */
  address: string;
  tls?: DeploymentTargetTls;
  target_security?: TargetSecurity;
};

/**
 * Deployment Targets
 *
 * Explicit target addresses and TLS settings, keyed by service name.
 */
export type DeploymentTargets = {
  [key: string]: DeploymentTarget;
};

/**
 * Deployment Target Status
 *
 * A saved target address and TLS settings, or a discovery rule resolved by the publisher. Runtime updates accept explicit addresses only. Control does not resolve discovery rules.
 */
export type DeploymentTargetStatus = {
  /**
   * The application supplies its bound HTTP listener at publication time.
   */
  app?: true;
  /**
   * The target hostname or IP address and port.
   */
  address?: string;
  tls?: DeploymentTargetTls;
  target_security?: TargetSecurity;
  discovery?: ProjectTargetDiscovery;
};

/**
 * Create Deployment Request
 *
 * A deployment name and targets for existing project service declarations.
 */
export type CreateDeploymentRequest = {
  /**
   * Project-unique name; local is reserved for client-side selection.
   */
  name: string;
  targets: DeploymentTargets;
};

/**
 * Update Deployment Request
 *
 * Replace address, TLS trust, and target encryption exceptions for selected existing services. Omitted services keep their values. Within a submitted target, omit target_security to restore strict encryption. Visitor policies stay unchanged. This cannot add or remove services or change their names, protocols, hostname ownership, or publisher permission.
 */
export type UpdateDeploymentRequest = {
  targets: DeploymentTargets;
};

/**
 * Deployment Service
 *
 * The saved service, protocol, trust revision, and endpoint for a deployment binding.
 */
export type DeploymentService = {
  /**
   * The bound service ID.
   */
  id: ResourceId;
  protocol: ServiceProtocol;
  /**
   * The version of the service's approved protocol and target TLS trust.
   */
  trust_revision: number;
  endpoint?: ServiceEndpoint;
};

/**
 * Deployment
 *
 * A saved deployment with its target settings and service bindings.
 */
export type Deployment = {
  /**
   * Current integration name for this environment. Omitted when unassigned.
   */
  via?: string;
  /**
   * The stable identifier of this record. Treat it as opaque.
   */
  id: string;
  team_id: ResourceId;
  /**
   * The portable project key derived from its Git origin and configuration path.
   */
  project_key: string;
  /**
   * The deployment's configuration key.
   */
  name: string;
  /**
   * The version of this saved record. Send the observed value when making a conditional change.
   */
  revision: number;
  /**
   * Target settings keyed by project service name.
   */
  targets: {
    [key: string]: DeploymentTargetStatus;
  };
  /**
   * The services included in this request or response.
   */
  services: {
    [key: string]: DeploymentService;
  };
};

/**
 * Deployment Page
 *
 * A page of deployments visible to the caller.
 */
export type DeploymentPage = {
  /**
   * The deployments included in this response.
   */
  deployments: Array<Deployment>;
  /**
   * Pass this value as the cursor for the next page. Omitted when there are no more results.
   */
  next_cursor?: string;
};

/**
 * Project Target Discovery
 *
 * An AWS resource the assigned publisher resolves using its own credentials. Control does not discover targets or credentials. EKS requires the Kubernetes protocol; RDS requires PostgreSQL or MySQL, checked against provider metadata.
 */
export type ProjectTargetDiscovery = {
  /**
   * Whether the publisher resolves an EKS cluster or an RDS database.
   */
  type: "eks" | "rds";
  /**
   * Defaults to the assigned AWS integration's region. If provided, it must match. Required without an integration.
   */
  region?: string;
  /**
   * The selected Kubernetes or database cluster name.
   */
  cluster?: string;
  /**
   * The RDS instance identifier to resolve.
   */
  instance?: string;
  /**
   * Select the database writer or reader endpoint.
   */
  endpoint?: "writer" | "reader";
};

/**
 * Publisher Deployment Report
 *
 * Deployment details covered by the publisher's signed process assertion. They are self-reported, not cloud verification or permission.
 *
 * Values stay fixed within a process run. Deployment, provider, replica, and instance also stay tied to this publisher identity across restarts.
 */
export type PublisherDeploymentReport = {
  /**
   * The stable ID of the deployment.
   */
  deployment_id: string;
  /**
   * A self-reported provider label, such as aws, fly, hetzner, or local. It does not verify cloud identity or select an integration.
   */
  provider: string;
  /**
   * The publisher-reported stable key for this deployment replica.
   */
  replica_key: string;
  /**
   * The cloud instance identifier reported by the publisher.
   */
  instance: string;
  /**
   * Reported digest-pinned image reference, without a tag, scheme or credentials. Control does not inspect the running image.
   */
  image: string;
  /**
   * The software version reported by the publisher.
   */
  software_version: string;
  /**
   * The deployment template version reported by the publisher.
   */
  template_version: string;
  /**
   * SHA-256 digest of the deployment template reported by the publisher.
   */
  template_sha256: string;
};

/**
 * Publisher Deployment Observation
 *
 * A publisher deployment report with receipt times and the deployment ID checked by control. The deployment and replica remain tied to this publisher identity. The report does not prove cloud state, image identity, or target health.
 */
export type PublisherDeploymentObservation = {
  report: PublisherDeploymentReport;
  /**
   * The stable ID of the deployment.
   */
  deployment_id: string;
  /**
   * These details are reported by the publisher, not verified against cloud state.
   */
  evidence: "publisher_reported";
  /**
   * When control first received this observation.
   */
  first_observed_at: string;
  /**
   * When the server observed this state.
   */
  observed_at: string;
};

/**
 * Publisher Runtime Status
 *
 * The last explicitly started publisher process, retained after stop or lease expiry. Active means its lease is live.
 *
 * This does not prove target reachability or a fixed outgoing IP address. The source seen by control may differ from the source seen by targets and grants no access.
 */
export type PublisherRuntimeStatus = {
  /**
   * The enrolled publisher identity ID.
   */
  publisher_identity_id: string;
  /**
   * The stable ID of the team.
   */
  team_id: string;
  /**
   * A unique ID for this start of the publisher process.
   */
  process_run_id: string;
  /**
   * The publisher process generation, encoded as a decimal string. Maximum: `9223372036854775807`. Keep it as a string in JavaScript, or use `BigInt` for arithmetic.
   */
  epoch: string;
  /**
   * The process state was observed by control.
   */
  evidence: "control_observed";
  /**
   * The IP address family observed for this publisher process.
   */
  address_family: "ipv4" | "ipv6" | "unknown";
  /**
   * When this process or publication started.
   */
  started_at: string;
  /**
   * When the server observed this state.
   */
  observed_at: string;
  /**
   * When control most recently heard from this publisher process.
   */
  last_seen_at: string;
  /**
   * When the current lease expires unless it is renewed.
   */
  lease_expires_at: string;
  /**
   * When the publisher explicitly stopped this process run.
   */
  stopped_at?: string;
  /**
   * Whether the process lease is still live. This does not prove target reachability.
   */
  active: boolean;
  deployment?: PublisherDeploymentObservation;
};

/**
 * Service Protocol
 *
 * The application protocol served by the service.
 */
export type ServiceProtocol = "http" | "tcp" | "mysql" | "postgres" | "kubernetes";

/**
 * Target Encryption Exceptions
 *
 * Choose exceptions for the publisher's connection to a target outside loopback. Omit this object, or send an empty object, to require verified TLS with hybrid post-quantum key agreement. Each omitted flag defaults to false.
 *
 * - For an HTTP target such as `http://web.internal:3000`, set `allow_plaintext: true`.
 * - For a TLS target that supports only classical key agreement, set `allow_classical_tls: true`. Its certificate and hostname must still verify.
 *
 * These flags are independent: allowing plaintext does not allow classical TLS, and allowing classical TLS does not allow plaintext. Neither changes visitor TLS. Set certificate trust separately with `target_tls` on a service or `tls` on a deployment target.
 */
export type TargetSecurity = {
  /**
   * Allow an unencrypted connection to a non-loopback target. Omission uses false. This does not allow classical TLS or change visitor TLS.
   */
  allow_plaintext?: boolean;
  /**
   * Allow classical key agreement for target TLS while still verifying its certificate and hostname. Omission uses false. This does not allow plaintext or change visitor TLS.
   */
  allow_classical_tls?: boolean;
};

/**
 * Service Endpoint
 *
 * The service's visitor hostname and public port. HTTP uses shared port 443, including while public access is disabled. Other protocols use zero when no public port is reserved; temporary disablement keeps an existing reservation.
 *
 * Only `public=true` enables ingress. This is separate from a machine-local connector port and from publisher-to-target TLS trust.
 */
export type ServiceEndpoint = {
  /**
   * The service hostname visitors connect to.
   */
  hostname: string;
  /**
   * The port number used by this public service endpoint.
   */
  port: number;
  /**
   * Whether visitors can reach the service through ingress. Visitor access rules still apply.
   */
  public: boolean;
};

/**
 * Resource ID
 *
 * An opaque resource identifier. Pass it unchanged between requests.
 */
export type ResourceId = string;

/**
 * Problem Code
 *
 * A stable error code for programmatic handling.
 */
export type ProblemCode =
  | "invalid_request"
  | "traffic_selection_invalid"
  | "unauthenticated"
  | "forbidden"
  | "guest_demo_only"
  | "guest_ip_changed"
  | "guest_issuance_limited"
  | "guest_trial_exhausted"
  | "not_found"
  | "conflict"
  | "credential_delivery_unavailable"
  | "stale_network_binding"
  | "project_managed"
  | "rate_limited"
  | "unavailable"
  | "internal"
  | "name_unavailable"
  | "policy_revision_stale"
  | "dns_setup_pending"
  | "placement_unavailable"
  | "publisher_starting"
  | "publisher_capacity"
  | "publisher_unavailable"
  | "member_hostname_depth_exceeded"
  | "issuance_retry";

/**
 * Problem
 *
 * An error response with a stable code and a human-readable explanation.
 */
export type Problem = {
  /**
   * A URI identifying this kind of problem.
   */
  type: string;
  /**
   * A short human-readable name for this error.
   */
  title: string;
  /**
   * The HTTP status code for this error.
   */
  status: number;
  /**
   * Stable error code for programmatic handling.
   */
  code: ProblemCode;
  /**
   * The ID used to identify this request.
   */
  request_id: string;
  /**
   * A human-readable explanation of this failure.
   */
  detail: string;
  /**
   * The earliest time to retry the failed operation, when supplied.
   */
  retry_at?: string;
  /**
   * Optional fields specific to the error code. Ignore unknown keys.
   *
   * A `404 not_found` may include `allowed_namespace`: an authorized ASCII hostname of at most 253 bytes. Validate it before displaying it. It is omitted after membership loss or when an independent fault also caused denial. It does not reveal a rejected hostname's owner or whether another team's service exists.
   */
  details?: {
    [key: string]: unknown;
  };
};

/**
 * The stable ID of the team.
 */
export type TeamIdQuery = ResourceId;

export type GetIntegrationSetupData = {
  body?: never;
  path: {
    /**
     * The nonsecret reference returned after infrastructure verification.
     */
    reference: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/integration-setups/{reference}";
};

export type GetIntegrationSetupErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type GetIntegrationSetupError = GetIntegrationSetupErrors[keyof GetIntegrationSetupErrors];

export type GetIntegrationSetupResponses = {
  /**
   * Verified infrastructure awaiting approval
   */
  200: IntegrationSetup;
};

export type GetIntegrationSetupResponse =
  GetIntegrationSetupResponses[keyof GetIntegrationSetupResponses];

export type ApproveIntegrationData = {
  body?: never;
  path: {
    /**
     * The nonsecret reference of the verified installation.
     */
    reference: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/integration-setups/{reference}";
};

export type ApproveIntegrationErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type ApproveIntegrationError = ApproveIntegrationErrors[keyof ApproveIntegrationErrors];

export type ApproveIntegrationResponses = {
  /**
   * Paired integration
   */
  200: Integration;
};

export type ApproveIntegrationResponse =
  ApproveIntegrationResponses[keyof ApproveIntegrationResponses];

export type ListIntegrationsData = {
  body?: never;
  path?: never;
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
    /**
     * Resume the previous listing for this team and caller using its next_cursor.
     */
    cursor?: string;
  };
  url: "/v1/integrations";
};

export type ListIntegrationsErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type ListIntegrationsError = ListIntegrationsErrors[keyof ListIntegrationsErrors];

export type ListIntegrationsResponses = {
  /**
   * Visible integrations
   */
  200: IntegrationPage;
};

export type ListIntegrationsResponse = ListIntegrationsResponses[keyof ListIntegrationsResponses];

export type CreateIntegrationData = {
  body: IntegrationSpec;
  path?: never;
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/integrations";
};

export type CreateIntegrationErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type CreateIntegrationError = CreateIntegrationErrors[keyof CreateIntegrationErrors];

export type CreateIntegrationResponses = {
  /**
   * Pending integration
   */
  201: Integration;
};

export type CreateIntegrationResponse =
  CreateIntegrationResponses[keyof CreateIntegrationResponses];

export type RemoveIntegrationData = {
  body?: never;
  path: {
    /**
     * The stable ID returned when the integration was created.
     */
    integration_id: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/integrations/{integration_id}";
};

export type RemoveIntegrationErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type RemoveIntegrationError = RemoveIntegrationErrors[keyof RemoveIntegrationErrors];

export type RemoveIntegrationResponses = {
  /**
   * Integration removed
   */
  204: void;
};

export type RemoveIntegrationResponse =
  RemoveIntegrationResponses[keyof RemoveIntegrationResponses];

export type RenameIntegrationData = {
  /**
   * The replacement name.
   */
  body: {
    /**
     * A name not already used by another integration on this team.
     */
    name: string;
  };
  path: {
    /**
     * The stable ID returned when the integration was created.
     */
    integration_id: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/integrations/{integration_id}";
};

export type RenameIntegrationErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type RenameIntegrationError = RenameIntegrationErrors[keyof RenameIntegrationErrors];

export type RenameIntegrationResponses = {
  /**
   * Integration renamed
   */
  204: void;
};

export type RenameIntegrationResponse =
  RenameIntegrationResponses[keyof RenameIntegrationResponses];

export type ListIntegrationPublishersData = {
  body?: never;
  path: {
    /**
     * The stable ID returned when the integration was created.
     */
    integration_id: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
    /**
     * Omit for the first page. Pass the previous page's `next_cursor` unchanged for the same team, integration and caller.
     */
    cursor?: string;
  };
  url: "/v1/integrations/{integration_id}/publishers";
};

export type ListIntegrationPublishersErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type ListIntegrationPublishersError =
  ListIntegrationPublishersErrors[keyof ListIntegrationPublishersErrors];

export type ListIntegrationPublishersResponses = {
  /**
   * Current publisher processes, including publishers waiting for assignments.
   */
  200: IntegrationPublisherPage;
};

export type ListIntegrationPublishersResponse =
  ListIntegrationPublishersResponses[keyof ListIntegrationPublishersResponses];

export type SetIntegrationUseData = {
  /**
   * Permission for one specific team membership.
   */
  body: {
    /**
     * The membership ID. Leaving and rejoining creates a different membership.
     */
    membership_id: string;
    /**
     * Set to true to grant use or false to revoke it.
     */
    allow: boolean;
  };
  path: {
    /**
     * The stable ID of a paired integration.
     */
    integration_id: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/integrations/{integration_id}/use";
};

export type SetIntegrationUseErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type SetIntegrationUseError = SetIntegrationUseErrors[keyof SetIntegrationUseErrors];

export type SetIntegrationUseResponses = {
  /**
   * Permission saved
   */
  204: void;
};

export type SetIntegrationUseResponse =
  SetIntegrationUseResponses[keyof SetIntegrationUseResponses];

export type ListDeploymentsData = {
  body?: never;
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
    /**
     * Return entries after this cursor. Use the value from the previous page.
     */
    after?: string;
    /**
     * Maximum number of entries to return in this page.
     */
    limit?: number;
  };
  url: "/v1/projects/{project_key}/deployments";
};

export type ListDeploymentsErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type ListDeploymentsError = ListDeploymentsErrors[keyof ListDeploymentsErrors];

export type ListDeploymentsResponses = {
  /**
   * Authorized deployment page
   */
  200: DeploymentPage;
};

export type ListDeploymentsResponse = ListDeploymentsResponses[keyof ListDeploymentsResponses];

export type CreateDeploymentData = {
  body: CreateDeploymentRequest;
  headers: {
    /**
     * A caller-chosen key for retrying the same operation. Keep the key and request unchanged.
     */
    "Idempotency-Key": string;
  };
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/projects/{project_key}/deployments";
};

export type CreateDeploymentErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type CreateDeploymentError = CreateDeploymentErrors[keyof CreateDeploymentErrors];

export type CreateDeploymentResponses = {
  /**
   * Created or recovered deployment
   */
  201: Deployment;
};

export type CreateDeploymentResponse = CreateDeploymentResponses[keyof CreateDeploymentResponses];

export type DeleteDeploymentData = {
  body?: never;
  headers?: {
    /**
     * Required to retire. Copy the latest ETag exactly, including quotes: `"7"`. Missing returns `428`; stale returns `412`.
     */
    "If-Match"?: string;
  };
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
    /**
     * Deployment name or ID within the selected project.
     */
    deployment: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/projects/{project_key}/deployments/{deployment}";
};

export type DeleteDeploymentErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type DeleteDeploymentError = DeleteDeploymentErrors[keyof DeleteDeploymentErrors];

export type DeleteDeploymentResponses = {
  /**
   * Deployment retired
   */
  204: void;
};

export type DeleteDeploymentResponse = DeleteDeploymentResponses[keyof DeleteDeploymentResponses];

export type GetDeploymentData = {
  body?: never;
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
    /**
     * Deployment name or ID within the selected project.
     */
    deployment: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/projects/{project_key}/deployments/{deployment}";
};

export type GetDeploymentErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type GetDeploymentError = GetDeploymentErrors[keyof GetDeploymentErrors];

export type GetDeploymentResponses = {
  /**
   * Saved deployment
   */
  200: Deployment;
};

export type GetDeploymentResponse = GetDeploymentResponses[keyof GetDeploymentResponses];

export type UpdateDeploymentData = {
  body: UpdateDeploymentRequest;
  headers?: {
    /**
     * Required to update. Copy the latest ETag exactly, including quotes: `"7"`. Missing returns `428`; stale returns `412`.
     */
    "If-Match"?: string;
  };
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
    /**
     * Deployment name or ID within the selected project.
     */
    deployment: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/projects/{project_key}/deployments/{deployment}";
};

export type UpdateDeploymentErrors = {
  /**
   * Request failed. For `412`, read the deployment again and review its current targets before retrying with its new ETag. For `428`, send the current deployment ETag in `If-Match`.
   */
  default: Problem;
};

export type UpdateDeploymentError = UpdateDeploymentErrors[keyof UpdateDeploymentErrors];

export type UpdateDeploymentResponses = {
  /**
   * Updated deployment
   */
  200: Deployment;
};

export type UpdateDeploymentResponse = UpdateDeploymentResponses[keyof UpdateDeploymentResponses];

export type CreateDeploymentPublisherEnrollmentData = {
  body: CreateDeploymentPublisherEnrollmentRequest;
  headers: {
    /**
     * A caller-chosen key for retrying the same operation. Keep the key and request unchanged.
     */
    "Idempotency-Key": string;
  };
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
    /**
     * Deployment name or ID within the selected project.
     */
    deployment: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/projects/{project_key}/deployments/{deployment}/publisher-enrollments";
};

export type CreateDeploymentPublisherEnrollmentErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type CreateDeploymentPublisherEnrollmentError =
  CreateDeploymentPublisherEnrollmentErrors[keyof CreateDeploymentPublisherEnrollmentErrors];

export type CreateDeploymentPublisherEnrollmentResponses = {
  /**
   * New or recovered bounded enrollment
   */
  201: DeploymentPublisherEnrollment;
};

export type CreateDeploymentPublisherEnrollmentResponse =
  CreateDeploymentPublisherEnrollmentResponses[keyof CreateDeploymentPublisherEnrollmentResponses];

export type ListDeploymentPublishersData = {
  body?: never;
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
    /**
     * The deployment key selected in project configuration.
     */
    deployment: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
    /**
     * Return entries after this cursor. Use the value from the previous page.
     */
    after?: string;
    /**
     * Maximum number of entries to return in this page.
     */
    limit?: number;
  };
  url: "/v1/projects/{project_key}/deployments/{deployment}/publishers";
};

export type ListDeploymentPublishersErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type ListDeploymentPublishersError =
  ListDeploymentPublishersErrors[keyof ListDeploymentPublishersErrors];

export type ListDeploymentPublishersResponses = {
  /**
   * Deployment publisher page in bytewise publisher ID order
   */
  200: DeploymentPublisherPage;
};

export type ListDeploymentPublishersResponse =
  ListDeploymentPublishersResponses[keyof ListDeploymentPublishersResponses];

export type RevokeDeploymentPublisherData = {
  body?: never;
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
    /**
     * The deployment key selected in project configuration.
     */
    deployment: string;
    /**
     * The publisher identity ID within the selected deployment.
     */
    publisher: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/projects/{project_key}/deployments/{deployment}/publishers/{publisher}";
};

export type RevokeDeploymentPublisherErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type RevokeDeploymentPublisherError =
  RevokeDeploymentPublisherErrors[keyof RevokeDeploymentPublisherErrors];

export type RevokeDeploymentPublisherResponses = {
  /**
   * Publisher revoked
   */
  204: void;
};

export type RevokeDeploymentPublisherResponse =
  RevokeDeploymentPublisherResponses[keyof RevokeDeploymentPublisherResponses];

export type GetDeploymentPublisherData = {
  body?: never;
  path: {
    /**
     * The portable project key derived from its Git origin and configuration path.
     */
    project_key: string;
    /**
     * The deployment key selected in project configuration.
     */
    deployment: string;
    /**
     * The publisher identity ID within the selected deployment.
     */
    publisher: string;
  };
  query: {
    /**
     * The stable ID of the team.
     */
    team_id: ResourceId;
  };
  url: "/v1/projects/{project_key}/deployments/{deployment}/publishers/{publisher}";
};

export type GetDeploymentPublisherErrors = {
  /**
   * Request failed
   */
  default: Problem;
};

export type GetDeploymentPublisherError =
  GetDeploymentPublisherErrors[keyof GetDeploymentPublisherErrors];

export type GetDeploymentPublisherResponses = {
  /**
   * Publisher observation without credentials or targets
   */
  200: DeploymentPublisher;
};

export type GetDeploymentPublisherResponse =
  GetDeploymentPublisherResponses[keyof GetDeploymentPublisherResponses];
