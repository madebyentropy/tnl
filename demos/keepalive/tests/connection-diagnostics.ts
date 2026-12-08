import { createHash, randomBytes } from "node:crypto";

// make one tag per fresh HTTPS connection, not per retry group. keep the
// normal HTTP/1.1 offer; the tag is not a protocol the publisher selects.
export function newVisitorProbeTag() {
  const nonce = randomBytes(16);
  return {
    ALPNProtocols: ["http/1.1", `tnl-probe-${nonce.toString("hex")}`],
    clientHelloId: createHash("sha256").update(nonce).digest("hex").slice(0, 32),
  };
}

const errorNames = new Set([
  "Error",
  "TypeError",
  "SyntaxError",
  "AbortError",
  "TimeoutError",
  "AggregateError",
  "AssertionError",
]);
const errorCodes = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "EPIPE",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ABORT_ERR",
  "ERR_STREAM_PREMATURE_CLOSE",
  "ERR_ASSERTION",
  "UND_ERR_SOCKET",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_BODY_TIMEOUT",
  "smoke.deadline",
  "smoke.byte_limit",
  "smoke.response_limit",
  "smoke.issuance_blocked",
  "smoke.origin_blocked",
  "smoke.redirect_blocked",
  "smoke.operation_failed",
]);

// preserve bounded cause classifications without error messages, URLs, stacks,
// or arbitrary properties from a network library.
export function networkFailure(error: unknown) {
  const causes: { name: string; code?: string }[] = [];
  const seen = new Set<unknown>();
  for (let current = error; current != null && !seen.has(current) && causes.length < 4;) {
    seen.add(current);
    const name =
      current instanceof Error && errorNames.has(current.name) ? current.name : "unknown";
    const code =
      typeof current === "object" &&
      "code" in current &&
      typeof current.code === "string" &&
      errorCodes.has(current.code)
        ? current.code
        : undefined;
    causes.push({ name, ...(code === undefined ? {} : { code }) });
    current = current instanceof Error ? current.cause : undefined;
  }
  return causes;
}
