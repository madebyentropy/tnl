// generated from contracts/control/public/v1 with @hey-api/openapi-ts; do not edit.

import type {
  Client,
  ClientMeta,
  Options as Options2,
  RequestResult,
  TDataShape,
} from "./client/index.js";
import type {
  ApproveIntegrationData,
  ApproveIntegrationErrors,
  ApproveIntegrationResponses,
  CreateDeploymentData,
  CreateDeploymentErrors,
  CreateDeploymentPublisherEnrollmentData,
  CreateDeploymentPublisherEnrollmentErrors,
  CreateDeploymentPublisherEnrollmentResponses,
  CreateDeploymentResponses,
  CreateIntegrationData,
  CreateIntegrationErrors,
  CreateIntegrationResponses,
  DeleteDeploymentData,
  DeleteDeploymentErrors,
  DeleteDeploymentResponses,
  GetDeploymentData,
  GetDeploymentErrors,
  GetDeploymentPublisherData,
  GetDeploymentPublisherErrors,
  GetDeploymentPublisherResponses,
  GetDeploymentResponses,
  GetIntegrationSetupData,
  GetIntegrationSetupErrors,
  GetIntegrationSetupResponses,
  ListDeploymentPublishersData,
  ListDeploymentPublishersErrors,
  ListDeploymentPublishersResponses,
  ListDeploymentsData,
  ListDeploymentsErrors,
  ListDeploymentsResponses,
  ListIntegrationPublishersData,
  ListIntegrationPublishersErrors,
  ListIntegrationPublishersResponses,
  ListIntegrationsData,
  ListIntegrationsErrors,
  ListIntegrationsResponses,
  RemoveIntegrationData,
  RemoveIntegrationErrors,
  RemoveIntegrationResponses,
  RenameIntegrationData,
  RenameIntegrationErrors,
  RenameIntegrationResponses,
  RevokeDeploymentPublisherData,
  RevokeDeploymentPublisherErrors,
  RevokeDeploymentPublisherResponses,
  SetIntegrationUseData,
  SetIntegrationUseErrors,
  SetIntegrationUseResponses,
  UpdateDeploymentData,
  UpdateDeploymentErrors,
  UpdateDeploymentResponses,
} from "./types.gen.js";
import {
  approveIntegrationResponseSchema,
  createDeploymentPublisherEnrollmentResponseSchema,
  createDeploymentResponseSchema,
  createIntegrationResponseSchema,
  deleteDeploymentResponseSchema,
  getDeploymentPublisherResponseSchema,
  getDeploymentResponseSchema,
  getIntegrationSetupResponseSchema,
  listDeploymentPublishersResponseSchema,
  listDeploymentsResponseSchema,
  listIntegrationPublishersResponseSchema,
  listIntegrationsResponseSchema,
  removeIntegrationResponseSchema,
  renameIntegrationResponseSchema,
  revokeDeploymentPublisherResponseSchema,
  setIntegrationUseResponseSchema,
  updateDeploymentResponseSchema,
} from "./zod.gen.js";

export type Options<
  TData extends TDataShape = TDataShape,
  ThrowOnError extends boolean = boolean,
  TResponse = unknown,
> = Options2<Omit<TData, "headers">, ThrowOnError, TResponse> &
  (TData extends { headers: infer THeaders }
    ? { headers: THeaders | Headers | [string, string][] }
    : unknown) & {
    /**
     * You can provide a client instance returned by `createClient()` instead of
     * individual options. This might be also useful if you want to implement a
     * custom client.
     */
    client: Client;
    /**
     * You can pass arbitrary values through the `meta` object. This can be
     * used to access values that aren't defined as part of the SDK function.
     */
    meta?: keyof ClientMeta extends never ? Record<string, unknown> : ClientMeta;
  };

/**
 * Review an installation
 *
 * Team administrators can review the verified infrastructure and publisher identity before pairing. A setup reference alone grants no access.
 */
export const getIntegrationSetup = <ThrowOnError extends boolean = false>(
  options: Options<GetIntegrationSetupData, ThrowOnError>,
): RequestResult<GetIntegrationSetupResponses, GetIntegrationSetupErrors, ThrowOnError> =>
  options.client.get<GetIntegrationSetupResponses, GetIntegrationSetupErrors, ThrowOnError>({
    responseValidator: async (data) => await getIntegrationSetupResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/integration-setups/{reference}",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Approve an installation
 *
 * A team administrator pairs the exact installation reviewed before its approval deadline. An installation deployed first creates a fresh integration. The approver receives permission to use it.
 */
export const approveIntegration = <ThrowOnError extends boolean = false>(
  options: Options<ApproveIntegrationData, ThrowOnError>,
): RequestResult<ApproveIntegrationResponses, ApproveIntegrationErrors, ThrowOnError> =>
  options.client.post<ApproveIntegrationResponses, ApproveIntegrationErrors, ThrowOnError>({
    responseValidator: async (data) => await approveIntegrationResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/integration-setups/{reference}",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * List integrations
 *
 * Team administrators see all integrations, including pending registrations. Other members see only integrations they can use. Listing never starts a publisher.
 */
export const listIntegrations = <ThrowOnError extends boolean = false>(
  options: Options<ListIntegrationsData, ThrowOnError>,
): RequestResult<ListIntegrationsResponses, ListIntegrationsErrors, ThrowOnError> =>
  options.client.get<ListIntegrationsResponses, ListIntegrationsErrors, ThrowOnError>({
    responseValidator: async (data) => await listIntegrationsResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/integrations",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Create an integration
 *
 * Team administrators can reserve a name before deploying infrastructure. Returns immediately with a pending registration. The integration cannot serve environments until the team approves a verified installation.
 */
export const createIntegration = <ThrowOnError extends boolean = false>(
  options: Options<CreateIntegrationData, ThrowOnError>,
): RequestResult<CreateIntegrationResponses, CreateIntegrationErrors, ThrowOnError> =>
  options.client.post<CreateIntegrationResponses, CreateIntegrationErrors, ThrowOnError>({
    responseValidator: async (data) => await createIntegrationResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/integrations",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers),
    },
  });

/**
 * Remove an integration
 *
 * Team administrators can remove an unassigned integration. Reassign or remove its environments first. Removing the registration does not delete customer infrastructure.
 */
export const removeIntegration = <ThrowOnError extends boolean = false>(
  options: Options<RemoveIntegrationData, ThrowOnError>,
): RequestResult<RemoveIntegrationResponses, RemoveIntegrationErrors, ThrowOnError> =>
  options.client.delete<RemoveIntegrationResponses, RemoveIntegrationErrors, ThrowOnError>({
    responseValidator: async (data) => await removeIntegrationResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/integrations/{integration_id}",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Rename an integration
 *
 * Team administrators can change the name used in project configuration. Existing assignments keep their identity. Update the name in configuration before the next push.
 */
export const renameIntegration = <ThrowOnError extends boolean = false>(
  options: Options<RenameIntegrationData, ThrowOnError>,
): RequestResult<RenameIntegrationResponses, RenameIntegrationErrors, ThrowOnError> =>
  options.client.patch<RenameIntegrationResponses, RenameIntegrationErrors, ThrowOnError>({
    responseValidator: async (data) => await renameIntegrationResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/integrations/{integration_id}",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers),
    },
  });

/**
 * List integration publishers
 *
 * Requires team administrator access. Returns one row per publisher with a current lease across all projects assigned to this integration.
 *
 * A stopped process may remain visible until its lease expires. Listing never starts compute or probes a target.
 */
export const listIntegrationPublishers = <ThrowOnError extends boolean = false>(
  options: Options<ListIntegrationPublishersData, ThrowOnError>,
): RequestResult<
  ListIntegrationPublishersResponses,
  ListIntegrationPublishersErrors,
  ThrowOnError
> =>
  options.client.get<
    ListIntegrationPublishersResponses,
    ListIntegrationPublishersErrors,
    ThrowOnError
  >({
    responseValidator: async (data) =>
      await listIntegrationPublishersResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/integrations/{integration_id}/publishers",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Set integration use permission
 *
 * Team administrators can allow or deny a current membership permission to assign this integration. This does not grant project management or visitor access. Revocation blocks future pushes without stopping existing publishers.
 */
export const setIntegrationUse = <ThrowOnError extends boolean = false>(
  options: Options<SetIntegrationUseData, ThrowOnError>,
): RequestResult<SetIntegrationUseResponses, SetIntegrationUseErrors, ThrowOnError> =>
  options.client.put<SetIntegrationUseResponses, SetIntegrationUseErrors, ThrowOnError>({
    responseValidator: async (data) => await setIntegrationUseResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/integrations/{integration_id}/use",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers),
    },
  });

/**
 * List deployments
 *
 * List deployments in ID order. Team managers see all deployments for this project. Scoped management credentials see only approved deployments and services, with unrelated services and targets excluded before pagination.
 *
 * Publisher credentials and enrollment secrets are excluded.
 */
export const listDeployments = <ThrowOnError extends boolean = false>(
  options: Options<ListDeploymentsData, ThrowOnError>,
): RequestResult<ListDeploymentsResponses, ListDeploymentsErrors, ThrowOnError> =>
  options.client.get<ListDeploymentsResponses, ListDeploymentsErrors, ThrowOnError>({
    responseValidator: async (data) => await listDeploymentsResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Create a deployment
 *
 * Create a deployment from the project's existing service declarations. Requires a team manager or a management credential that explicitly covers all current and future deployments and each submitted service.
 *
 * The `Idempotency-Key` belongs to the acting person or machine. A retry returns the same deployment and cannot recreate a deleted one. Creation does not grant permission to connect or publish.
 *
 * First [apply project configuration](#tag/projects/PUT/v1/projects/{project_key}/configuration) declaring the `web` service used in the example. Then create `staging` with an HTTP target reachable by its publisher.
 */
export const createDeployment = <ThrowOnError extends boolean = false>(
  options: Options<CreateDeploymentData, ThrowOnError>,
): RequestResult<CreateDeploymentResponses, CreateDeploymentErrors, ThrowOnError> =>
  options.client.post<CreateDeploymentResponses, CreateDeploymentErrors, ThrowOnError>({
    responseValidator: async (data) => await createDeploymentResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers),
    },
  });

/**
 * Retire a deployment
 *
 * Retire the deployment's services, enrollments, and publishers. Requires the latest strong `ETag` and management permission for the deployment and every service being removed. Permission to read a filtered deployment is not enough to delete its other services.
 *
 * Other deployments and the project's service declarations are kept.
 */
export const deleteDeployment = <ThrowOnError extends boolean = false>(
  options: Options<DeleteDeploymentData, ThrowOnError>,
): RequestResult<DeleteDeploymentResponses, DeleteDeploymentErrors, ThrowOnError> =>
  options.client.delete<DeleteDeploymentResponses, DeleteDeploymentErrors, ThrowOnError>({
    responseValidator: async (data) => await deleteDeploymentResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments/{deployment}",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Get a deployment
 *
 * Read a deployment using team management or scoped deployment-management permission. Scoped callers see only approved services and targets. The `ETag` covers the entire deployment.
 *
 * Save the response's `ETag`, including its quotes. Send it in `If-Match` when [updating](#tag/deployments/PATCH/v1/projects/{project_key}/deployments/{deployment}) or [retiring](#tag/deployments/DELETE/v1/projects/{project_key}/deployments/{deployment}) this deployment.
 */
export const getDeployment = <ThrowOnError extends boolean = false>(
  options: Options<GetDeploymentData, ThrowOnError>,
): RequestResult<GetDeploymentResponses, GetDeploymentErrors, ThrowOnError> =>
  options.client.get<GetDeploymentResponses, GetDeploymentErrors, ThrowOnError>({
    responseValidator: async (data) => await getDeploymentResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments/{deployment}",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Update deployment targets
 *
 * Update selected existing targets and target TLS settings. Requires a team manager or management permission for the deployment and every submitted service.
 *
 * Send the latest strong `ETag` as the update condition. A stale condition returns `412`; a missing condition returns `428`. Omitted services keep their targets and policies.
 *
 * For each submitted service, send its complete target address, TLS trust, and encryption exceptions. Omitting `target_security` restores strict target encryption; include any exception you want to keep. Visitor access and visitor TLS policy stay unchanged.
 *
 * If [Get a deployment](#tag/deployments/GET/v1/projects/{project_key}/deployments/{deployment}) returns `ETag: "7"`, send:
 *
 * ```http
 * If-Match: "7"
 * Content-Type: application/json
 * ```
 *
 * ```json
 * {
 * "targets": {
 * "web": {
 * "address": "http://web.internal:3001",
 * "target_security": {"allow_plaintext": true}
 * }
 * }
 * }
 * ```
 *
 * Keep the quotes around `7`. On `412`, read the deployment again, review the current targets, and retry with its new ETag.
 */
export const updateDeployment = <ThrowOnError extends boolean = false>(
  options: Options<UpdateDeploymentData, ThrowOnError>,
): RequestResult<UpdateDeploymentResponses, UpdateDeploymentErrors, ThrowOnError> =>
  options.client.patch<UpdateDeploymentResponses, UpdateDeploymentErrors, ThrowOnError>({
    responseValidator: async (data) => await updateDeploymentResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments/{deployment}",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers),
    },
  });

/**
 * Create a deployment publisher enrollment
 *
 * Approve publisher setup for selected existing services. Requires a team manager or management permission for this deployment and every selected service. Enrollment cannot outlive that permission.
 *
 * The request key belongs to the acting person or machine. It recovers the same secret only while the permissions, selected services, expiry, and remaining enrollment capacity are valid.
 *
 * Redeem the secret through the deployment publisher enrollment endpoint. This does not create AWS resources or grant general management, connector, or namespace access.
 */
export const createDeploymentPublisherEnrollment = <ThrowOnError extends boolean = false>(
  options: Options<CreateDeploymentPublisherEnrollmentData, ThrowOnError>,
): RequestResult<
  CreateDeploymentPublisherEnrollmentResponses,
  CreateDeploymentPublisherEnrollmentErrors,
  ThrowOnError
> =>
  options.client.post<
    CreateDeploymentPublisherEnrollmentResponses,
    CreateDeploymentPublisherEnrollmentErrors,
    ThrowOnError
  >({
    responseValidator: async (data) =>
      await createDeploymentPublisherEnrollmentResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments/{deployment}/publisher-enrollments",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers),
    },
  });

/**
 * List deployment publishers
 *
 * Return authorized publishers, including revoked identities and saved observations. A scoped management credential sees only publishers whose complete service and protocol scope it covers; filtering happens before pagination. Older whole-deployment publishers require a team manager.
 *
 * Enrollment secrets and targets are excluded.
 */
export const listDeploymentPublishers = <ThrowOnError extends boolean = false>(
  options: Options<ListDeploymentPublishersData, ThrowOnError>,
): RequestResult<ListDeploymentPublishersResponses, ListDeploymentPublishersErrors, ThrowOnError> =>
  options.client.get<
    ListDeploymentPublishersResponses,
    ListDeploymentPublishersErrors,
    ThrowOnError
  >({
    responseValidator: async (data) =>
      await listDeploymentPublishersResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments/{deployment}/publishers",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Revoke a deployment publisher
 *
 * Revoke this publisher's identity, grants, leases, and active publications. Requires a team manager or management permission covering its complete deployment, service, and protocol scope. Older whole-deployment publishers require a manager.
 *
 * Repeating the request is safe. The last observation is kept; other publishers and shared enrollment capacity are unaffected. Applying configuration or replaying enrollment cannot restore this identity.
 */
export const revokeDeploymentPublisher = <ThrowOnError extends boolean = false>(
  options: Options<RevokeDeploymentPublisherData, ThrowOnError>,
): RequestResult<
  RevokeDeploymentPublisherResponses,
  RevokeDeploymentPublisherErrors,
  ThrowOnError
> =>
  options.client.delete<
    RevokeDeploymentPublisherResponses,
    RevokeDeploymentPublisherErrors,
    ThrowOnError
  >({
    responseValidator: async (data) =>
      await revokeDeploymentPublisherResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments/{deployment}/publishers/{publisher}",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });

/**
 * Get a deployment publisher
 *
 * Read the publisher's approved scope and latest observation. Requires a team manager or permission covering this deployment and all services and protocols assigned to the publisher. Older whole-deployment publishers require a manager.
 */
export const getDeploymentPublisher = <ThrowOnError extends boolean = false>(
  options: Options<GetDeploymentPublisherData, ThrowOnError>,
): RequestResult<GetDeploymentPublisherResponses, GetDeploymentPublisherErrors, ThrowOnError> =>
  options.client.get<GetDeploymentPublisherResponses, GetDeploymentPublisherErrors, ThrowOnError>({
    responseValidator: async (data) => await getDeploymentPublisherResponseSchema.parseAsync(data),
    security: [
      {
        key: "bearerAuth",
        scheme: "bearer",
        type: "http",
      },
    ],
    url: "/v1/projects/{project_key}/deployments/{deployment}/publishers/{publisher}",
    ...options,
    headers:
      options.headers instanceof Headers || Array.isArray(options.headers)
        ? Object.fromEntries(new Headers(options.headers))
        : options.headers,
  });
