// generated from contracts/integrations/telemetry/v1/openapi.yaml with @hey-api/openapi-ts; do not edit.

import * as z from "zod";

/**
 * Client
 *
 * Client version, operating system, architecture, and CI status.
 */
export const clientSchema = z.strictObject({
  version: z.string().min(1).max(64),
  os: z.enum(["darwin", "linux", "windows", "other"]),
  arch: z.enum(["amd64", "arm64", "other"]),
  ci: z.boolean(),
});

/**
 * Activity
 *
 * An installation's current client and server activity.
 */
export const activitySchema = z.strictObject({
  schema_version: z.literal(1),
  installation_id: z.string().regex(/^inst_[A-Za-z0-9]{22}$/),
  server_kind: z.enum(["hosted", "self_hosted"]),
  client: clientSchema,
});

/**
 * Publication Ready
 *
 * The server and publication mode of a newly ready service.
 */
export const publicationReadySchema = z.strictObject({
  server_kind: z.enum(["hosted", "self_hosted"]),
  publish_mode: z.enum(["app", "demo"]),
  framework: z.enum(["vite", "next", "other"]).optional(),
});

/**
 * Integration Outcome
 *
 * The integration type and how far it progressed.
 */
export const integrationOutcomeSchema = z.strictObject({
  kind: z.enum(["oauth", "webhook"]),
  outcome: z.enum(["ready", "redirected", "reached_receiver"]),
  delivery: z.enum(["fanout", "selected"]).optional(),
});

/**
 * Operation
 *
 * The connection operation being measured.
 */
export const operationSchema = z.enum(["relay_connect", "direct_connect", "fallback", "recovery"]);

/**
 * Path
 *
 * The transport used for the connection.
 */
export const pathSchema = z.enum(["quic", "wss", "direct_udp"]);

/**
 * Outcome
 *
 * Whether the operation succeeded, failed, or was canceled.
 */
export const outcomeSchema = z.enum(["succeeded", "failed", "canceled"]);

/**
 * Command Outcome
 *
 * The command, action, result, and optional failure classification.
 */
export const commandOutcomeSchema = z.strictObject({
  command: z.enum([
    "init",
    "login",
    "logout",
    "publish",
    "status",
    "watch",
    "wait",
    "connect",
    "inspect",
    "alias",
    "webhook",
    "config",
    "team",
    "domain",
    "url",
    "share",
    "feedback",
    "publisher",
    "apply",
    "admin",
    "other",
  ]),
  action: z
    .enum([
      "list",
      "show",
      "inspect",
      "create",
      "update",
      "delete",
      "get",
      "set",
      "add",
      "remove",
      "use",
      "release",
      "revoke",
      "current",
      "members",
      "join",
      "leave",
      "accept",
      "path",
      "check",
      "generate",
      "set-role",
      "reply",
      "resolve",
      "reopen",
      "watch",
      "status",
      "drain",
      "allow",
      "block",
      "start",
      "stop",
      "install",
      "uninstall",
      "other",
    ])
    .optional(),
  outcome: outcomeSchema,
  failure_stage: z
    .enum(["setup", "command", "authentication", "local_service", "public_url"])
    .optional(),
  diagnostic_code: z
    .string()
    .regex(/^TNL_[A-Z_]{1,64}$/)
    .optional(),
});

/**
 * Duration
 *
 * The elapsed-time group: under 1 second, under 10 seconds, under 1 minute, or longer.
 */
export const durationSchema = z.enum(["lt_1s", "lt_10s", "lt_1m", "longer"]);

/**
 * Measurement
 *
 * The count of connection outcomes in one operation, transport, and duration group.
 */
export const measurementSchema = z.strictObject({
  operation: operationSchema,
  path: pathSchema,
  outcome: outcomeSchema,
  duration: durationSchema.optional(),
  count: z.int().gte(1).lte(1000000000),
});

/**
 * Transport Report
 *
 * Aggregated connection measurements from a publisher or connector.
 */
export const transportReportSchema = z.strictObject({
  role: z.enum(["publisher", "connector"]),
  measurements: z.array(measurementSchema).min(1).max(144),
});

/**
 * Event ID
 *
 * A unique event ID. Keep it unchanged when retrying delivery.
 */
export const eventIdSchema = z.string().regex(/^tev_[A-Za-z0-9]{22}$/);

/**
 * Command Event
 *
 * The outcome of a CLI command.
 */
export const commandEventSchema = z.strictObject({
  event_id: eventIdSchema,
  event_version: z.literal(1),
  name: z.enum(["command.outcome"]),
  payload: commandOutcomeSchema,
});

/**
 * Ready Event
 *
 * An observation that a service publication became ready.
 */
export const readyEventSchema = z.strictObject({
  event_id: eventIdSchema,
  event_version: z.literal(1),
  name: z.enum(["tunnel.ready"]),
  payload: publicationReadySchema,
});

/**
 * Demo Event
 *
 * An observation that a demo received its first ping.
 */
export const demoEventSchema = z.strictObject({
  event_id: eventIdSchema,
  event_version: z.literal(1),
  name: z.enum(["demo.first_ping"]),
  payload: z.strictObject({}),
});

/**
 * Integration Event
 *
 * The outcome of an OAuth or webhook integration.
 */
export const integrationEventSchema = z.strictObject({
  event_id: eventIdSchema,
  event_version: z.literal(1),
  name: z.enum(["integration.outcome"]),
  payload: integrationOutcomeSchema,
});

/**
 * Transport Event
 *
 * Aggregated connection setup, fallback, and recovery measurements.
 */
export const transportEventSchema = z.strictObject({
  event_id: eventIdSchema,
  event_version: z.literal(1),
  name: z.enum(["transport.report"]),
  payload: transportReportSchema,
});

/**
 * Event
 *
 * A recorded event and the data associated with it.
 */
export const eventSchema = z.discriminatedUnion("name", [
  commandEventSchema.extend({ name: z.literal("command.outcome") }),
  readyEventSchema.extend({ name: z.literal("tunnel.ready") }),
  demoEventSchema.extend({ name: z.literal("demo.first_ping") }),
  integrationEventSchema.extend({ name: z.literal("integration.outcome") }),
  transportEventSchema.extend({ name: z.literal("transport.report") }),
]);

/**
 * Collected Event
 *
 * A telemetry event paired with the client that recorded it.
 */
export const collectedEventSchema = z.strictObject({
  client: clientSchema,
  event: eventSchema,
});

/**
 * Batch
 *
 * Up to 25 client events, identified for safe retries.
 */
export const batchSchema = z.strictObject({
  schema_version: z.literal(1),
  installation_id: z.string().regex(/^inst_[A-Za-z0-9]{22}$/),
  events: z.array(collectedEventSchema).min(1).max(25),
});
