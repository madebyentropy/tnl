import { expect, test } from "vitest";
import { workerTailDecoder } from "./worker-tail.ts";
import { workerEvidence } from "./worker-evidence.ts";

const requestID = "2a0b1fea-6cc2-4812-a73f-2334252cd7b4";
const releaseID = "a".repeat(64);
const final = {
  event: "keepalive_read",
  requestID,
  releaseID,
  path: "/app.js",
  status: 503,
  attempts: [],
};

test("stream decoding handles arbitrary chunk boundaries and never retains raw invocation fields", () => {
  const rows: object[] = [];
  const evidence = workerEvidence(releaseID, ["/app.js"], 10, (value) => rows.push(value));
  const decode = workerTailDecoder(evidence.ingest, evidence.invalid, evidence.notice);
  const input =
    JSON.stringify(
      {
        request: { headers: { Authorization: "private-secret" } },
        logs: [{ message: [JSON.stringify({ ...final, response: 'private-response } { " \\' })] }],
      },
      null,
      2,
    ) +
    "\nWarning: logs sampled; private endpoint\n" +
    JSON.stringify(final) +
    "\n";
  for (let offset = 0; offset < input.length; offset += 7)
    decode.push(input.slice(offset, offset + 7));
  decode.end();
  expect(rows).toEqual([final]);
  expect(evidence.snapshot()).toMatchObject({
    parserHealthy: true,
    duplicates: 1,
    warnings: { sampling_notice: 1 },
  });
  expect(JSON.stringify(rows)).not.toMatch(/private|Authorization/);
});

test("oversized and unfinished invocations are explicit parser failures", () => {
  let invalid = 0;
  const rows: unknown[] = [];
  const decode = workerTailDecoder(
    (value) => rows.push(value),
    () => invalid++,
    () => {},
  );
  decode.push(JSON.stringify({ private: "x".repeat(262_145) }));
  decode.push(JSON.stringify(final));
  decode.push('{"logs": [');
  decode.end();
  expect(invalid).toBe(2);
  expect(rows).toEqual([final]);
});

test("sanitized warning summaries survive offline reconciliation without inferring sampling caused gaps", () => {
  const evidence = workerEvidence(releaseID, ["/app.js"]);
  evidence.measured({ event: "reader_transfer", requestID, path: "/app.js" });
  evidence.ingest({
    event: "worker_tail_summary",
    reason: "denied",
    capacityExhausted: false,
    invalidRecords: 0,
    duplicates: 0,
    conflictingFinals: 0,
    warnings: { sampling_notice: 0, truncation_notice: 0, authentication_denied: 1, other: 0 },
  });
  expect(evidence.snapshot()).toMatchObject({
    parserHealthy: true,
    measuredComplete: false,
    missingFinals: 1,
    warnings: { authentication_denied: 1, sampling_notice: 0 },
    terminations: { denied: 1 },
  });
});
