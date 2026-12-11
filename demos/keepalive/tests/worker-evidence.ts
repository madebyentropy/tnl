import * as z from "zod/mini";
import { hostOrigin, SHARED_HOST } from "../src/peers/host.ts";

const id = z.uuid();
const status = z.nullable(z.int().check(z.minimum(100), z.maximum(599)));
const attempt = z.int().check(z.minimum(1), z.maximum(8));

// reconciliation retains only IDs, attempt bits and statuses. raw invocation
// headers, bodies, addresses and arbitrary CLI text never leave this boundary.
export function workerEvidence(
  releaseID: string,
  paths: readonly string[],
  capacity = 24_000,
  observe?: (value: object) => void,
) {
  if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > 100_000)
    throw new Error("invalid evidence capacity");
  const publicPaths = new Set(paths.filter((path) => !path.startsWith("/hosting/")));
  const path = z.string().check(
    z.maxLength(160),
    z.refine((value) => publicPaths.has(value)),
  );
  const start = z.object({
    event: z.literal("keepalive_attempt_start"),
    requestID: id,
    releaseID: z.literal(releaseID),
    attempt,
    path: z.string().check(
      z.maxLength(160),
      z.refine((value) => publicPaths.has(value) || value === "/__keepalive/peers"),
    ),
    // raw invocations include an origin; sanitized campaign rows omit it.
    requestedOrigin: z.optional(
      z.string().check(z.refine((value) => value === SHARED_HOST || hostOrigin(value))),
    ),
  });
  const final = z.object({
    event: z.literal("keepalive_read"),
    requestID: id,
    releaseID: z.literal(releaseID),
    path,
    status,
    attempts: z.array(z.object({ attempt })).check(z.maxLength(8)),
  });
  const measured = z.object({ event: z.literal("reader_transfer"), requestID: id, path });
  const count = z.int().check(z.nonnegative());
  const tailSummary = z.object({
    event: z.literal("worker_tail_summary"),
    invalidRecords: count,
    capacityExhausted: z.boolean(),
    duplicates: count,
    conflictingFinals: count,
    reason: z.literal(["deadline", "signal", "denied", "exited", "start_failed"]),
    warnings: z.strictObject({
      sampling_notice: count,
      truncation_notice: count,
      authentication_denied: count,
      other: count,
    }),
  });
  type Entry = {
    expected: boolean;
    starts: number;
    final: boolean;
    required: number;
    status: number | null;
    path?: string;
  };
  const records = new Map<string, Entry>();
  const warnings = { sampling_notice: 0, truncation_notice: 0, authentication_denied: 0, other: 0 };
  let invalidRecords = 0;
  let duplicates = 0;
  let conflictingFinals = 0;
  let untrackedMeasurements = 0;
  const terminations = { deadline: 0, signal: 0, denied: 0, exited: 0, start_failed: 0 };
  let capacityExhausted = false;
  function entry(id: string) {
    let value = records.get(id);
    if (value === undefined) {
      if (records.size >= capacity) {
        capacityExhausted = true;
        return undefined;
      }
      value = { expected: false, starts: 0, final: false, required: 0, status: null };
      records.set(id, value);
    }
    return value;
  }
  function ingest(value: unknown) {
    if (typeof value === "string") {
      if (value.length > 262_144) {
        invalidRecords++;
        return;
      }
      try {
        value = JSON.parse(value);
      } catch {
        return;
      }
    }
    if (!value || typeof value !== "object" || !("event" in value)) return;
    if (value.event === "keepalive_attempt_start") {
      const parsed = start.safeParse(value);
      if (!parsed.success) {
        invalidRecords++;
        return;
      }
      const record = entry(parsed.data.requestID);
      if (record === undefined) return;
      const bit = 1 << (parsed.data.attempt - 1);
      if (record.starts & bit) duplicates++;
      else {
        const { requestedOrigin: _origin, ...sanitized } = parsed.data;
        observe?.(sanitized);
      }
      record.starts |= bit;
    } else if (value.event === "keepalive_read") {
      const parsed = final.safeParse(value);
      if (!parsed.success) {
        invalidRecords++;
        return;
      }
      const record = entry(parsed.data.requestID);
      if (record === undefined) return;
      const required = parsed.data.attempts.reduce(
        (mask, { attempt }) => mask | (1 << (attempt - 1)),
        0,
      );
      if (record.final) {
        duplicates++;
        if (
          record.status !== parsed.data.status ||
          record.required !== required ||
          record.path !== parsed.data.path
        )
          conflictingFinals++;
        return;
      }
      if (record.path !== undefined && record.path !== parsed.data.path) {
        invalidRecords++;
        return;
      }
      observe?.(parsed.data);
      record.final = true;
      record.path = parsed.data.path;
      record.status = parsed.data.status;
      record.required = required;
    } else if (value.event === "worker_tail_summary") {
      const parsed = tailSummary.safeParse(value);
      if (!parsed.success) {
        invalidRecords++;
        return;
      }
      invalidRecords += parsed.data.invalidRecords;
      duplicates += parsed.data.duplicates;
      conflictingFinals += parsed.data.conflictingFinals;
      capacityExhausted ||= parsed.data.capacityExhausted;
      terminations[parsed.data.reason]++;
      for (const key of Object.keys(warnings) as (keyof typeof warnings)[])
        warnings[key] += parsed.data.warnings[key];
    }
  }
  return {
    measured(value: unknown) {
      const parsed = measured.safeParse(value);
      if (parsed.success) {
        const record = entry(parsed.data.requestID);
        if (record === undefined) untrackedMeasurements++;
        else {
          if (record.path !== undefined && record.path !== parsed.data.path) invalidRecords++;
          record.expected = true;
          record.path ??= parsed.data.path;
        }
      } else if (
        value &&
        typeof value === "object" &&
        "event" in value &&
        value.event === "reader_transfer"
      ) {
        invalidRecords++;
      }
    },
    ingest(value: unknown) {
      const envelope = z
        .object({
          logs: z
            .array(z.object({ message: z.array(z.unknown()).check(z.maxLength(32)) }))
            .check(z.maxLength(1024)),
        })
        .safeParse(value);
      if (envelope.success) {
        for (const log of envelope.data.logs) for (const item of log.message) ingest(item);
      } else if (value && typeof value === "object" && "logs" in value) invalidRecords++;
      else ingest(value);
    },
    invalid() {
      invalidRecords++;
    },
    notice(text: string) {
      // warnings are evidence categories, not proof of why records went missing.
      const bounded = text.slice(0, 4096);
      const category =
        /authentication error|unauthori[sz]ed|forbidden|HTTP[ :]+(?:401|403)\b/i.test(bounded)
          ? "authentication_denied"
          : /sampl(?:ing|ed)/i.test(bounded)
            ? "sampling_notice"
            : /truncat|dropp(?:ed|ing).*logs/i.test(bounded)
              ? "truncation_notice"
              : bounded.trim()
                ? "other"
                : undefined;
      if (category !== undefined) warnings[category]++;
      return category;
    },
    snapshot() {
      const expected = [...records].filter(([, value]) => value.expected);
      const missing = expected.filter(([, value]) => !value.final);
      const missingStarts = expected.filter(
        ([, value]) => value.final && (value.required & ~value.starts) !== 0,
      );
      const missingAttempts = missingStarts.reduce(
        (count, [, value]) =>
          count + (value.required & ~value.starts).toString(2).replaceAll("0", "").length,
        0,
      );
      return {
        capacity,
        retainedRequests: records.size,
        capacityExhausted,
        invalidRecords,
        duplicates,
        conflictingFinals,
        untrackedMeasurements,
        measuredRequests: expected.length,
        matchedFinals: expected.length - missing.length,
        missingFinals: missing.length,
        missingAttemptStarts: missingAttempts,
        missingAttemptStartRequests: missingStarts.length,
        startsWithoutFinal: [...records.values()].filter(
          (value) => value.starts !== 0 && !value.final,
        ).length,
        unmatchedFinals: [...records.values()].filter((value) => value.final && !value.expected)
          .length,
        measuredHTTPErrorFinals: expected.filter(
          ([, value]) => value.final && value.status !== null && value.status >= 400,
        ).length,
        warnings: { ...warnings },
        terminations: { ...terminations },
        sourceSummaryReceived: Object.values(terminations).some((count) => count > 0),
        parserHealthy: invalidRecords === 0 && !capacityExhausted && conflictingFinals === 0,
        measuredComplete:
          expected.length > 0 &&
          missing.length === 0 &&
          missingStarts.length === 0 &&
          invalidRecords === 0 &&
          !capacityExhausted &&
          conflictingFinals === 0,
        missingFinalSample: missing.slice(0, 32).map(([id]) => id),
      };
    },
  };
}
