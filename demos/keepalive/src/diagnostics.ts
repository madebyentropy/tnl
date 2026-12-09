import * as z from "zod/mini";
import { HTTPFailure, TransportFailure } from "./network.ts";
import { ConfirmationFailure } from "./peers/confirmation.ts";
import { publicationFailureDiagnosticSchema } from "../../../packages/ts/src/internal/publication_failure.ts";

const errorName = z.literal([
  "Error",
  "TypeError",
  "SyntaxError",
  "AbortError",
  "TimeoutError",
  "AggregateError",
  "AssertionError",
  "TnlError",
  "unknown",
]);
const errorCode = z.literal(
  (
    "ECONNRESET ECONNREFUSED EPIPE ETIMEDOUT EHOSTUNREACH ENETUNREACH ENOTFOUND EAI_AGAIN ABORT_ERR ERR_STREAM_PREMATURE_CLOSE ERR_ASSERTION " +
    "UND_ERR_SOCKET UND_ERR_CONNECT_TIMEOUT UND_ERR_HEADERS_TIMEOUT UND_ERR_BODY_TIMEOUT " +
    "sdk.publication_failed sdk.certificate_unavailable sdk.certificate_invalid sdk.publication_cleanup_failed sdk.cleanup_failed " +
    "sdk.owner_conflict sdk.authentication_required sdk.publisher_setup_required sdk.configuration_invalid sdk.service_unprepared " +
    "sdk.connection_unavailable sdk.wasm_unavailable sdk.wasm_invalid sdk.client_closed sdk.client_capacity sdk.unexpected " +
    "smoke.deadline smoke.byte_limit smoke.response_limit smoke.issuance_blocked smoke.origin_blocked smoke.redirect_blocked smoke.operation_failed"
  ).split(" "),
);
// browsers report zero for an opaque redirect, not an http status.
const httpStatus = z.int().check(z.minimum(0), z.maximum(599));
export const safeCause = z.strictObject({
  name: errorName,
  code: z.optional(errorCode),
  status: z.optional(httpStatus),
  confirmationStage: z.optional(
    z.literal([
      "transport",
      "status",
      "decode",
      "validate",
      "wrong_run",
      "donor_left",
      "invitation",
      "reverse_proof",
      "promotion_expired",
    ]),
  ),
  publication: z.optional(publicationFailureDiagnosticSchema),
  failureID: z.optional(z.string().check(z.regex(/^publication-[1-9][0-9]{0,19}$/))),
});

function joinedErrors(error: Error): readonly unknown[] | undefined {
  if (error instanceof AggregateError) return error.errors;
  // the sdk's TnlCleanupError keeps its independent cleanup error here.
  if ("errors" in error && Array.isArray(error.errors)) return error.errors;
  return undefined;
}

// never serialize messages, stacks, urls, keys, or arbitrary error properties.
// include aggregate siblings so a cancellation cannot hide a cleanup failure.
export function safeCauses(error: unknown): z.infer<typeof safeCause>[] {
  const causes: z.infer<typeof safeCause>[] = [];
  const seen = new Set<unknown>();
  const pending = [error];
  while (pending.length && causes.length < 4) {
    const current = pending.shift();
    if (current == null || seen.has(current)) continue;
    seen.add(current);
    const name = errorName.safeParse(current instanceof Error ? current.name : undefined);
    const code = errorCode.safeParse(
      typeof current === "object" && "code" in current ? current.code : undefined,
    );
    causes.push({
      name: name.success ? name.data : "unknown",
      ...(code.success ? { code: code.data } : {}),
      ...(current instanceof HTTPFailure ? { status: current.status } : {}),
      ...(current instanceof ConfirmationFailure ? { confirmationStage: current.stage } : {}),
      ...publicationCause(current),
    });
    if (current instanceof Error) {
      pending.push(...(joinedErrors(current)?.slice(0, 4) ?? []), current.cause);
    }
  }
  return causes;
}

function publicationCause(value: unknown) {
  if (
    !(value instanceof Error) ||
    !("diagnostic" in value) ||
    !("failureID" in value) ||
    typeof value.failureID !== "string" ||
    !/^publication-[1-9][0-9]{0,19}$/.test(value.failureID)
  )
    return {};
  const parsed = publicationFailureDiagnosticSchema.safeParse(value.diagnostic);
  return parsed.success ? { publication: parsed.data, failureID: value.failureID } : {};
}

export function canceledBy(error: unknown, signal: AbortSignal): boolean {
  if (!signal.aborted) return false;
  let inspected = 0;
  function canceled(current: unknown, depth: number): boolean {
    if (depth > 8 || ++inspected > 32) return false;
    if (current === signal.reason) return true;
    if (!(current instanceof Error)) return false;
    const joined = joinedErrors(current);
    if (joined !== undefined)
      return (
        joined.length > 0 &&
        joined.length <= 8 &&
        joined.every((child) => canceled(child, depth + 1))
      );
    if (current.cause !== undefined) return canceled(current.cause, depth + 1);
    return current.name === "AbortError";
  }
  return canceled(error, 0);
}

export const failureStage = z.literal([
  "command",
  "release",
  "publisher_start",
  "enrollment",
  "certificate",
  "confirmation",
  "serving",
  "peer_stop",
  "publisher_close",
  "worker",
  "startup",
  "stop",
]);
export const failureReason = z.literal([
  "invalid",
  "startup_deadline",
  "canceled",
  "deadline",
  "http",
  "transport",
  "publisher_ended",
  "unexpected",
  "cleanup",
  "worker_crash",
  "stop_deadline",
]);
export const failureDiagnostic = z.strictObject({
  stage: failureStage,
  reason: failureReason,
  status: z.optional(httpStatus),
  causes: z.array(safeCause).check(z.maxLength(4)),
});
export type FailureDiagnostic = z.infer<typeof failureDiagnostic>;
export const turnEndReason = z.literal(["expired", "replacement", "surplus", "stopped"]);
export type TurnEndReason = z.infer<typeof turnEndReason>;

export class HostingFailure extends Error {
  readonly code = "keepalive.hosting";
  // a failed turn must clean up before a new one starts; never retry it in place.
  readonly retryable = false;
  readonly diagnostic: FailureDiagnostic;
  constructor(diagnostic: FailureDiagnostic, cause?: unknown) {
    super("This tab could not host the site.", { cause });
    this.diagnostic = diagnostic;
  }
}

export function hostingFailure(
  stage: z.infer<typeof failureStage>,
  cause: unknown,
  reason?: z.infer<typeof failureReason>,
) {
  const causes = safeCauses(cause);
  const status = causes.find((entry) => entry.status !== undefined)?.status;
  const deadline = causes.some((entry) => entry.name === "TimeoutError");
  const transport = causes.some(
    ({ code }) =>
      code !== "ERR_ASSERTION" && /^(E|UND_|sdk\.connection_unavailable$)/.test(code ?? ""),
  );
  return new HostingFailure(
    {
      stage,
      reason:
        reason ??
        (status !== undefined
          ? "http"
          : deadline
            ? "deadline"
            : transport || cause instanceof TransportFailure || cause instanceof TypeError
              ? "transport"
              : "unexpected"),
      ...(status === undefined ? {} : { status }),
      causes,
    },
    cause,
  );
}
