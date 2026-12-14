import * as z from "zod/mini";
import { hostNameSchema } from "../peers/host-names.ts";
import { hostOrigin, hostSchema, runIDSchema } from "../peers/host.ts";
import { releaseSchema } from "../release.ts";
import { PULSE_SECONDS } from "./activity.ts";
import { hostingConfig, invitationSchema } from "../enrollment.ts";
import { inheritedCertificate } from "./certificate.ts";
import { failureDiagnostic, turnEndReason } from "../diagnostics.ts";
import { admissionSnapshotSchema } from "../peers/admission.ts";

export const stopIntent = z.strictObject({
  reason: turnEndReason,
  at: z.int(),
});

export const hostCommand = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("start"),
    release: releaseSchema,
    files: z.map(z.string(), z.instanceof(ArrayBuffer)),
    config: hostingConfig,
    requestID: z.uuid(),
    inherited: z.optional(inheritedCertificate),
    bootstrap: z.boolean(),
    startupEndsAt: z.int(),
    name: hostNameSchema,
    firstHostToContact: z.optional(hostSchema.check(z.refine(({ origin }) => hostOrigin(origin)))),
    invitation: z.optional(invitationSchema),
    pageOrigin: z
      .url({ protocol: /^https?$/ })
      .check(z.refine((value) => new URL(value).origin === value)),
  }),
  z.strictObject({ type: z.literal("stop") }),
]);
export type HostStart = Extract<z.infer<typeof hostCommand>, { type: "start" }>;

export const hostUpdate = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("admission_diagnostic"),
    runID: runIDSchema,
    diagnostic: admissionSnapshotSchema,
  }),
  z.strictObject({
    type: z.literal("publisher_diagnostic"),
    // the SDK validates the record; the page transports a bounded envelope.
    // the campaign collector validates it again before writing private NDJSON.
    diagnostic: z.string().check(z.maxLength(4096)),
    stopIntent: z.optional(stopIntent),
  }),
  z.strictObject({
    type: z.literal("peer_diagnostic"),
    runID: runIDSchema,
    diagnostic: failureDiagnostic,
  }),
  z.strictObject({
    type: z.literal("retiring"),
    runID: z.optional(runIDSchema),
    requestedAt: z.int(),
    reason: z.literal(["expired", "replacement", "surplus", "stopped", "failure"]),
  }),
  z.strictObject({
    type: z.literal("published"),
    host: hostSchema.check(z.refine(({ origin }) => hostOrigin(origin))),
  }),
  z
    .strictObject({
      type: z.literal("hosting"),
      origin: z.url(),
      since: z.int(),
      endsAt: z.int(),
      startedAt: z.int(),
      hosts: z.int().check(z.positive()),
      saturated: z.boolean(),
      runID: runIDSchema,
      tabs: z.int().check(z.nonnegative()),
      localTabs: z.int().check(z.nonnegative()),
    })
    .check(z.refine(({ localTabs, tabs }) => localTabs <= tabs)),
  z.strictObject({
    type: z.literal("activity"),
    second: z.int().check(z.nonnegative()),
    pulse: z.string().check(z.length(PULSE_SECONDS), z.regex(/^[_|]+$/)),
    requests: z.int().check(z.nonnegative()),
  }),
  z.strictObject({
    type: z.literal("failed"),
    stopIntent: z.optional(stopIntent),
    diagnostic: z.optional(failureDiagnostic),
    cleanup: z.optional(z.array(failureDiagnostic).check(z.maxLength(2))),
    requests: z.optional(z.int().check(z.nonnegative())),
    runID: z.optional(runIDSchema),
  }),
  z.strictObject({
    type: z.literal("stopped"),
    stopIntent: z.optional(stopIntent),
    expired: z.boolean(),
    requests: z.int().check(z.nonnegative()),
    reason: z.optional(turnEndReason),
    runID: z.optional(runIDSchema),
  }),
]);
export type HostUpdate = z.infer<typeof hostUpdate>;
