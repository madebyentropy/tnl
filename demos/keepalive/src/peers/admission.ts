import * as z from "zod/mini";

export const admissionReasons = [
  "left",
  "cooldown",
  "pending_start",
  "target_filled",
  "demand",
  "young",
  "starting_limit",
  "spent",
  "not_selected",
  "slot_not_due",
  "startup_margin",
  "offer_unavailable",
  "offered",
  "promotion_pending",
  "confirmation_limit",
] as const;
const count = () => z.int().check(z.nonnegative());
export const admissionDecisionSchema = z.strictObject({
  reason: z.literal(admissionReasons),
  target: count(),
  window: count(),
  hosts: z.optional(count()),
  ready: z.optional(count()),
  starting: z.optional(count()),
  startsBudget: z.optional(count()),
  startingBudget: z.optional(count()),
  rank: z.optional(count()),
});
export type AdmissionDecision = Readonly<z.infer<typeof admissionDecisionSchema>>;
export const admissionSnapshotSchema = z.strictObject({
  at: count(),
  sequence: z.int().check(z.positive()),
  polls: z.int().check(z.positive()),
  last: admissionDecisionSchema,
  counts: z
    .array(
      z.strictObject({
        reason: z.literal(admissionReasons),
        count: count(),
      }),
    )
    .check(z.maxLength(admissionReasons.length)),
});
export type AdmissionSnapshot = Readonly<z.infer<typeof admissionSnapshotSchema>>;
