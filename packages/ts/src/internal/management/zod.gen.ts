// generated from contracts/control/public/v1 with @hey-api/openapi-ts; do not edit.

import * as z from "zod";

/**
 * Integration settings
 *
 * Choose the infrastructure once for the team. Projects refer to it by name.
 */
export const integrationSpecSchema = z.strictObject({
  name: z.string().regex(/^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$/),
  provider: z.enum(["aws", "host"]),
  compute: z.enum(["microvm", "ecs", "host"]),
  account_id: z
    .string()
    .regex(/^[0-9]{12}$/)
    .optional(),
  region: z.string().max(32).optional(),
});

/**
 * Team integration
 *
 * One team's reusable infrastructure registration. Pairing and permission to use it are separate.
 */
export const integrationSchema = z.strictObject({
  integration_id: z.string(),
  team_id: z.string(),
  spec: integrationSpecSchema,
  paired: z.boolean(),
  can_use: z.boolean(),
});

/**
 * Team integrations
 *
 * Up to 100 visible integrations in name order.
 */
export const integrationPageSchema = z.strictObject({
  integrations: z.array(integrationSchema),
  next_cursor: z.string().optional(),
});

/**
 * Publisher process
 *
 * The most recent state known to control for a publisher with a current lease.
 */
export const integrationPublisherObservationSchema = z.strictObject({
  publisher: z.string().regex(/^p-[a-z2-7]{12}$/),
  state: z.enum(["idle", "preparing", "ready", "draining", "unavailable"]),
  services: z.int().gte(0),
  connections: z.int().gte(0),
});

/**
 * Integration publishers
 *
 * Up to 100 current publisher processes in display ID order.
 */
export const integrationPublisherPageSchema = z.strictObject({
  publishers: z.array(integrationPublisherObservationSchema).max(100),
  next_cursor: z.string().optional(),
});

/**
 * Verified installation
 *
 * Infrastructure details verified by control for a team administrator to review before approval.
 */
export const integrationSetupSchema = z.strictObject({
  spec: integrationSpecSchema,
  integration_id: z.string().optional(),
  resource_id: z.string(),
  runtime_identity: z.string(),
  launcher_arn: z.string().optional(),
  approve_before: z.iso.datetime({ offset: true }),
  compute_resource: z.string().optional(),
  runtime_role_id: z.string().optional(),
});

/**
 * Deployment Target TLS
 *
 * TLS verification settings for the publisher's connection to the target. Use `system` certificate authorities by default, `aws-rds`, or PEM-encoded certificates.
 *
 * `aws-rds` selects the endpoint's regional roots locally and requires its hostname. Reads return the saved CA material. File paths, URLs, and discovery credentials are not accepted.
 */
export const deploymentTargetTlsSchema = z.strictObject({
  ca: z.string().max(1048576).optional(),
  hostname: z.string().min(1).max(253).optional(),
});

/**
 * Create Deployment Publisher Enrollment Request
 *
 * The services, enrollment capacity, and lifetime approved for new publishers.
 */
export const createDeploymentPublisherEnrollmentRequestSchema = z.strictObject({
  services: z.array(z.string().regex(/^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$/)).min(1),
  max_members: z.int().gte(1).lte(2147483647).optional().default(1),
  expires_in: z.int().gte(60).lte(86400).optional().default(600),
});

/**
 * Project Target Discovery
 *
 * An AWS resource the assigned publisher resolves using its own credentials. Control does not discover targets or credentials. EKS requires the Kubernetes protocol; RDS requires PostgreSQL or MySQL, checked against provider metadata.
 */
export const projectTargetDiscoverySchema = z.strictObject({
  type: z.enum(["eks", "rds"]),
  region: z.string().max(64).optional(),
  cluster: z.string().max(100).optional(),
  instance: z.string().max(100).optional(),
  endpoint: z.enum(["writer", "reader"]).optional(),
});

/**
 * Publisher Deployment Report
 *
 * Deployment details covered by the publisher's signed process assertion. They are self-reported, not cloud verification or permission.
 *
 * Values stay fixed within a process run. Deployment, provider, replica, and instance also stay tied to this publisher identity across restarts.
 */
export const publisherDeploymentReportSchema = z.strictObject({
  deployment_id: z
    .string()
    .max(48)
    .regex(/^[a-z0-9][a-z0-9-]{0,47}$/),
  provider: z
    .string()
    .min(1)
    .max(32)
    .regex(/^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$/),
  replica_key: z
    .string()
    .max(32)
    .regex(/^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$/),
  instance: z
    .string()
    .max(32)
    .regex(/^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$/),
  image: z
    .string()
    .max(512)
    .regex(/^[a-z0-9.-]+(:[0-9]+)?\/[a-z0-9._\/-]+@sha256:[a-f0-9]{64}$/),
  software_version: z
    .string()
    .max(64)
    .regex(/^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$/),
  template_version: z
    .string()
    .max(32)
    .regex(/^[A-Za-z0-9][A-Za-z0-9.+_-]{0,31}$/),
  template_sha256: z
    .string()
    .max(64)
    .regex(/^[a-f0-9]{64}$/),
});

/**
 * Publisher Deployment Observation
 *
 * A publisher deployment report with receipt times and the deployment ID checked by control. The deployment and replica remain tied to this publisher identity. The report does not prove cloud state, image identity, or target health.
 */
export const publisherDeploymentObservationSchema = z.strictObject({
  report: publisherDeploymentReportSchema,
  deployment_id: z.string(),
  evidence: z.enum(["publisher_reported"]),
  first_observed_at: z.iso.datetime({ offset: true }),
  observed_at: z.iso.datetime({ offset: true }),
});

/**
 * Publisher Runtime Status
 *
 * The last explicitly started publisher process, retained after stop or lease expiry. Active means its lease is live.
 *
 * This does not prove target reachability or a fixed outgoing IP address. The source seen by control may differ from the source seen by targets and grants no access.
 */
export const publisherRuntimeStatusSchema = z.strictObject({
  publisher_identity_id: z.string(),
  team_id: z.string(),
  process_run_id: z.string(),
  epoch: z.string().regex(/^[0-9]+$/),
  evidence: z.enum(["control_observed"]),
  address_family: z.enum(["ipv4", "ipv6", "unknown"]),
  started_at: z.iso.datetime({ offset: true }),
  observed_at: z.iso.datetime({ offset: true }),
  last_seen_at: z.iso.datetime({ offset: true }),
  lease_expires_at: z.iso.datetime({ offset: true }),
  stopped_at: z.iso.datetime({ offset: true }).optional(),
  active: z.boolean(),
  deployment: publisherDeploymentObservationSchema.optional(),
});

/**
 * Service Protocol
 *
 * The application protocol served by the service.
 */
export const serviceProtocolSchema = z.enum(["http", "tcp", "mysql", "postgres", "kubernetes"]);

/**
 * Deployment Publisher Enrollment
 *
 * The enrollment key, approved services, capacity, and expiry for this deployment. Deliver the key privately to the publisher. Recovering an enrollment preserves those values; it does not extend or replenish them.
 */
export const deploymentPublisherEnrollmentSchema = z.strictObject({
  enrollment_id: z.string(),
  enrollment_key: z.string(),
  deployment_id: z.string(),
  expires_at: z.iso.datetime({ offset: true }),
  max_members: z.int().gte(1).lte(2147483647),
  services: z.record(z.string(), serviceProtocolSchema),
});

/**
 * Deployment Publisher
 *
 * A deployment publisher and its latest saved observation, retained after revocation. Secrets, signing keys, access tokens, and targets are excluded.
 *
 * Healthy means the publisher acknowledged configuration and has a live lease. It does not prove database login or query readiness.
 */
export const deploymentPublisherSchema = z.strictObject({
  team_id: z.string(),
  project_key: z.string(),
  deployment_id: z.string(),
  deployment_name: z.string(),
  publisher_identity_id: z.string(),
  key_id: z.string(),
  observed_revision: z.string().regex(/^[0-9]+$/),
  current_revision: z.string().regex(/^[0-9]+$/),
  snapshot_at: z.iso.datetime({ offset: true }),
  acknowledged_at: z.iso.datetime({ offset: true }).optional(),
  healthy: z.boolean(),
  lease_expires_at: z.iso.datetime({ offset: true }).optional(),
  runtime: publisherRuntimeStatusSchema.optional(),
  services: z.record(z.string(), serviceProtocolSchema),
  revoked_at: z.iso.datetime({ offset: true }).optional(),
});

/**
 * Deployment Publisher Page
 *
 * A page of publishers belonging to a deployment.
 */
export const deploymentPublisherPageSchema = z.strictObject({
  publishers: z.array(deploymentPublisherSchema).max(100),
  next_cursor: z.string().optional(),
});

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
export const targetSecuritySchema = z.strictObject({
  allow_plaintext: z.boolean().optional().default(false),
  allow_classical_tls: z.boolean().optional().default(false),
});

/**
 * Deployment Target
 *
 * An explicit target address and optional TLS settings. Kubernetes targets require `tls`; an empty object uses system certificate authorities and the address's hostname.
 */
export const deploymentTargetSchema = z.strictObject({
  address: z.string().min(1).max(8192),
  tls: deploymentTargetTlsSchema.optional(),
  target_security: targetSecuritySchema.optional(),
});

/**
 * Deployment Targets
 *
 * Explicit target addresses and TLS settings, keyed by service name.
 */
export const deploymentTargetsSchema = z.record(z.string(), deploymentTargetSchema);

/**
 * Deployment Target Status
 *
 * A saved target address and TLS settings, or a discovery rule resolved by the publisher. Runtime updates accept explicit addresses only. Control does not resolve discovery rules.
 */
export const deploymentTargetStatusSchema = z.strictObject({
  app: z.literal(true).optional(),
  address: z.string().min(1).max(8192).optional(),
  tls: deploymentTargetTlsSchema.optional(),
  target_security: targetSecuritySchema.optional(),
  discovery: projectTargetDiscoverySchema.optional(),
});

/**
 * Create Deployment Request
 *
 * A deployment name and targets for existing project service declarations.
 */
export const createDeploymentRequestSchema = z.strictObject({
  name: z.string().regex(/^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$/),
  targets: deploymentTargetsSchema,
});

/**
 * Update Deployment Request
 *
 * Replace address, TLS trust, and target encryption exceptions for selected existing services. Omitted services keep their values. Within a submitted target, omit target_security to restore strict encryption. Visitor policies stay unchanged. This cannot add or remove services or change their names, protocols, hostname ownership, or publisher permission.
 */
export const updateDeploymentRequestSchema = z.strictObject({
  targets: deploymentTargetsSchema,
});

/**
 * Service Endpoint
 *
 * The service's visitor hostname and public port. HTTP uses shared port 443, including while public access is disabled. Other protocols use zero when no public port is reserved; temporary disablement keeps an existing reservation.
 *
 * Only `public=true` enables ingress. This is separate from a machine-local connector port and from publisher-to-target TLS trust.
 */
export const serviceEndpointSchema = z.strictObject({
  hostname: z.string().min(1).max(253),
  port: z.int().gte(0).lte(65535),
  public: z.boolean(),
});

/**
 * Resource ID
 *
 * An opaque resource identifier. Pass it unchanged between requests.
 */
export const resourceIdSchema = z
  .string()
  .min(1)
  .max(256)
  .regex(/^\S(?:.*\S)?$/);

/**
 * Deployment Service
 *
 * The saved service, protocol, trust revision, and endpoint for a deployment binding.
 */
export const deploymentServiceSchema = z.strictObject({
  id: resourceIdSchema,
  protocol: serviceProtocolSchema,
  trust_revision: z.int().gte(1),
  endpoint: serviceEndpointSchema.optional(),
});

/**
 * Deployment
 *
 * A saved deployment with its target settings and service bindings.
 */
export const deploymentSchema = z.strictObject({
  via: z.string().optional(),
  id: z.string(),
  team_id: resourceIdSchema,
  project_key: z.string(),
  name: z.string(),
  revision: z.int().gte(1),
  targets: z.record(z.string(), deploymentTargetStatusSchema),
  services: z.record(z.string(), deploymentServiceSchema),
});

/**
 * Deployment Page
 *
 * A page of deployments visible to the caller.
 */
export const deploymentPageSchema = z.strictObject({
  deployments: z.array(deploymentSchema).max(100),
  next_cursor: z.string().optional(),
});

/**
 * Problem Code
 *
 * A stable error code for programmatic handling.
 */
export const problemCodeSchema = z.enum([
  "invalid_request",
  "traffic_selection_invalid",
  "unauthenticated",
  "forbidden",
  "guest_demo_only",
  "guest_ip_changed",
  "guest_issuance_limited",
  "guest_trial_exhausted",
  "not_found",
  "conflict",
  "credential_delivery_unavailable",
  "stale_network_binding",
  "project_managed",
  "rate_limited",
  "unavailable",
  "internal",
  "name_unavailable",
  "policy_revision_stale",
  "dns_setup_pending",
  "placement_unavailable",
  "publisher_starting",
  "publisher_capacity",
  "publisher_unavailable",
  "member_hostname_depth_exceeded",
  "issuance_retry",
]);

/**
 * Problem
 *
 * An error response with a stable code and a human-readable explanation.
 */
export const problemSchema = z.strictObject({
  type: z.url(),
  title: z.string().min(1),
  status: z.int().gte(400).lte(599),
  code: problemCodeSchema,
  request_id: z.string().min(1),
  detail: z.string().min(1),
  retry_at: z.iso.datetime({ offset: true }).optional(),
  details: z.record(z.string(), z.unknown()).optional(),
});

/**
 * The stable ID of the team.
 */
export const teamIdQuerySchema = resourceIdSchema;

/**
 * Verified infrastructure awaiting approval
 */
export const getIntegrationSetupResponseSchema = integrationSetupSchema;

/**
 * Paired integration
 */
export const approveIntegrationResponseSchema = integrationSchema;

/**
 * Visible integrations
 */
export const listIntegrationsResponseSchema = integrationPageSchema;

/**
 * Pending integration
 */
export const createIntegrationResponseSchema = integrationSchema;

/**
 * Integration removed
 */
export const removeIntegrationResponseSchema = z.void();

/**
 * Integration renamed
 */
export const renameIntegrationResponseSchema = z.void();

/**
 * Current publisher processes, including publishers waiting for assignments.
 */
export const listIntegrationPublishersResponseSchema = integrationPublisherPageSchema;

/**
 * Permission saved
 */
export const setIntegrationUseResponseSchema = z.void();

/**
 * Authorized deployment page
 */
export const listDeploymentsResponseSchema = deploymentPageSchema;

/**
 * Created or recovered deployment
 */
export const createDeploymentResponseSchema = deploymentSchema;

/**
 * Deployment retired
 */
export const deleteDeploymentResponseSchema = z.void();

/**
 * Saved deployment
 */
export const getDeploymentResponseSchema = deploymentSchema;

/**
 * Updated deployment
 */
export const updateDeploymentResponseSchema = deploymentSchema;

/**
 * New or recovered bounded enrollment
 */
export const createDeploymentPublisherEnrollmentResponseSchema =
  deploymentPublisherEnrollmentSchema;

/**
 * Deployment publisher page in bytewise publisher ID order
 */
export const listDeploymentPublishersResponseSchema = deploymentPublisherPageSchema;

/**
 * Publisher revoked
 */
export const revokeDeploymentPublisherResponseSchema = z.void();

/**
 * Publisher observation without credentials or targets
 */
export const getDeploymentPublisherResponseSchema = deploymentPublisherSchema;
