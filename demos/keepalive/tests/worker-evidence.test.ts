import { expect, test } from "vitest";
import { workerEvidence } from "./worker-evidence.ts";

const releaseID = "a".repeat(64);
const requestID = "2a0b1fea-6cc2-4812-a73f-2334252cd7b4";
const origin = "https://site.prod.hosts.keepthisalive.com";
const start = {
  event: "keepalive_attempt_start",
  releaseID,
  requestID,
  path: "/app.js",
  attempt: 1,
  requestedOrigin: origin,
};
const final = {
  event: "keepalive_read",
  releaseID,
  requestID,
  path: "/app.js",
  status: 200,
  attempts: [{ attempt: 1 }],
};
const measured = { event: "reader_transfer", requestID, path: "/app.js" };

test("parser health never stands in for delivery completeness", () => {
  const evidence = workerEvidence(releaseID, ["/app.js"]);
  evidence.measured(measured);
  evidence.ingest(start);
  expect(evidence.snapshot()).toMatchObject({
    parserHealthy: true,
    measuredComplete: false,
    missingFinals: 1,
    missingFinalSample: [requestID],
  });
  evidence.ingest(final);
  expect(evidence.snapshot()).toMatchObject({
    measuredComplete: true,
    missingFinals: 0,
    missingAttemptStarts: 0,
  });
});

test("finals and attempt starts reconcile out of order and zero-attempt 503 stays an HTTP outcome", () => {
  const evidence = workerEvidence(releaseID, ["/app.js", "/style.css"]);
  evidence.ingest(final);
  evidence.measured(measured);
  expect(evidence.snapshot()).toMatchObject({ measuredComplete: false, missingAttemptStarts: 1 });
  evidence.ingest(start);
  expect(evidence.snapshot().measuredComplete).toBe(true);
  const empty = workerEvidence(releaseID, ["/app.js"]);
  empty.ingest({ ...final, status: 503, attempts: [] });
  empty.measured(measured);
  expect(empty.snapshot()).toMatchObject({ measuredComplete: true, measuredHTTPErrorFinals: 1 });
  empty.ingest(final);
  expect(empty.snapshot()).toMatchObject({
    measuredComplete: false,
    measuredHTTPErrorFinals: 1,
    duplicates: 1,
    conflictingFinals: 1,
  });
});

test("only allowlisted application facts survive raw invocation envelopes", () => {
  const evidence = workerEvidence(releaseID, ["/app.js"]);
  evidence.measured(measured);
  evidence.ingest({
    request: { headers: { Authorization: "private-secret" }, body: "private-body" },
    logs: [
      { message: [{ ...start, credential: "private-key" }] },
      { message: [JSON.stringify({ ...final, response: "private-response" })] },
    ],
  });
  evidence.notice("Warning: logs are being sampled; private hostname");
  evidence.notice("HTTP 403 Forbidden private authorization header");
  expect(evidence.snapshot()).toMatchObject({
    measuredComplete: true,
    warnings: { sampling_notice: 1, authentication_denied: 1 },
  });
  expect(JSON.stringify(evidence.snapshot())).not.toMatch(/private|Authorization|body|hostname/);
  evidence.ingest({ ...final, path: "/private?token=secret" });
  expect(evidence.snapshot()).toMatchObject({
    parserHealthy: false,
    invalidRecords: 1,
    measuredComplete: false,
  });
});

test("capacity exhaustion preserves existing request completion and stays explicit", () => {
  const evidence = workerEvidence(releaseID, ["/app.js"], 1);
  evidence.measured(measured);
  evidence.measured({ ...measured, requestID: "c02cfb30-93bd-4d9f-96a5-dbead6c706ea" });
  evidence.ingest(start);
  evidence.ingest(final);
  expect(evidence.snapshot()).toMatchObject({
    capacityExhausted: true,
    retainedRequests: 1,
    matchedFinals: 1,
    measuredComplete: false,
  });
});

test("sanitized starts omit raw origins and remain usable for offline matching", () => {
  const rows: object[] = [];
  const live = workerEvidence(releaseID, ["/app.js"], 10, (value) => rows.push(value));
  live.ingest(start);
  expect(rows).toEqual([
    {
      event: start.event,
      releaseID,
      requestID,
      path: start.path,
      attempt: 1,
    },
  ]);
  const offline = workerEvidence(releaseID, ["/app.js"]);
  offline.measured(measured);
  offline.ingest(rows[0]);
  offline.ingest(final);
  expect(offline.snapshot().measuredComplete).toBe(true);
  expect(JSON.stringify(rows)).not.toContain(origin);
});
