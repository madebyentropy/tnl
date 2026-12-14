import { expect, test, vi } from "vitest";
import {
  publicationDiagnosticReceiver,
  PublicationError,
  type PublicationDiagnostic,
} from "../../src/internal/publication_observer.js";
import { publicationError } from "../../src/internal/portable/publication.js";

const diagnostic = {
  kind: "lifecycle",
  phase: "visitors",
  result: "deadline",
  nativeCode: "deadline",
  runID: `srun_${"A".repeat(22)}`,
  sequence: 1,
  atUnixMS: 100,
  elapsedMS: 10,
  suppressed: 0,
  tlsCompleted: false,
  httpRequestReceived: false,
  capacityRequested: false,
  capacityAcknowledged: false,
};

test("portable diagnostics validate, bound and isolate application callbacks", async () => {
  const observer = vi.fn((_event: PublicationDiagnostic) => {
    throw new Error("private observer");
  });
  const receive = publicationDiagnosticReceiver(observer);
  receive("secret malformed JSON");
  receive(JSON.stringify({ ...diagnostic, credential: "secret" }));
  receive(JSON.stringify({ ...diagnostic, phase: "secret" }));
  receive(JSON.stringify({ ...diagnostic, nativeCode: "secret" }));
  receive("x".repeat(4097));
  expect(observer).not.toHaveBeenCalled();
  for (let i = 0; i < 100; i++) receive(JSON.stringify({ ...diagnostic, sequence: i + 1 }));
  expect(observer).not.toHaveBeenCalled();
  await Promise.resolve();
  expect(observer).toHaveBeenCalledTimes(32);
  expect(observer.mock.calls[0]?.[0]).toMatchObject({ suppressed: 68, sequence: 1 });
  expect(Object.isFrozen(observer.mock.calls[0]?.[0])).toBe(true);
  expect(JSON.stringify(observer.mock.calls)).not.toContain("secret");
  const rejected = publicationDiagnosticReceiver(async () => {
    throw new Error("secret");
  });
  rejected(JSON.stringify(diagnostic));
  await Promise.resolve();
});

test("publication failures retain only the approved diagnostic and stable failure identity", () => {
  const original = Object.assign(new Error("secret bridge"), {
    code: "sdk.connection_unavailable",
    failureID: "publication-3",
    diagnostic: { result: "deadline", nativeCode: "deadline" },
    privateKey: "secret",
  });
  const failure = publicationError(original);
  expect(failure).toBeInstanceOf(PublicationError);
  expect(failure).toMatchObject({
    code: "sdk.publication_failed",
    failureID: "publication-3",
    diagnostic: { result: "deadline", nativeCode: "deadline" },
  });
  expect(failure.cause).toBeUndefined();
  expect(JSON.stringify(failure)).not.toContain("secret");
  const invalid = publicationError({
    ...original,
    diagnostic: { result: "deadline", message: "secret" },
  });
  expect(invalid).not.toBeInstanceOf(PublicationError);
  expect(JSON.stringify(invalid)).not.toContain("secret");
});

test("a full diagnostic queue retains the joined terminal observation", async () => {
  const events: PublicationDiagnostic[] = [];
  const receive = publicationDiagnosticReceiver((event) => {
    events.push(event);
  });
  for (let i = 0; i < 32; i++) receive(JSON.stringify({ ...diagnostic, sequence: i + 1 }));
  receive(JSON.stringify({ ...diagnostic, phase: "closed", sequence: 33 }));
  await Promise.resolve();
  expect(events).toHaveLength(32);
  expect(events[0]).toMatchObject({ suppressed: 1 });
  expect(events.at(-1)).toMatchObject({ phase: "closed", sequence: 33 });
});

test("audit failure evidence survives a full visitor queue without exposing arbitrary fields", async () => {
  const report = {
    number: 1,
    batchAttempt: 1,
    events: 256,
    bodyBytes: 84_409,
    hostFetchInvoked: false,
    stage: "body_limit",
    result: "error",
    elapsedMS: 0,
  };
  const audit = {
    attempts: 2,
    retries: 1,
    delivered: 0,
    dropped: 256,
    pendingEvents: 0,
    pendingBytes: 0,
    firstFailure: report,
    lastFailure: { ...report, number: 2, result: "canceled" },
    last: report,
  };
  const events: PublicationDiagnostic[] = [];
  const receive = publicationDiagnosticReceiver((value) => {
    events.push(value);
  });
  for (let i = 0; i < 32; i++) receive(JSON.stringify({ ...diagnostic, sequence: i + 1 }));
  receive(JSON.stringify({ ...diagnostic, phase: "audit", sequence: 33, audit }));
  await Promise.resolve();
  expect(events.at(-1)?.audit?.firstFailure?.bodyBytes).toBe(84_409);
  expect(Object.isFrozen(events.at(-1)?.audit?.firstFailure)).toBe(true);
  expect(events).toHaveLength(32);
  receive(JSON.stringify({ ...diagnostic, audit: { ...audit, token: "secret" } }));
  receive(
    JSON.stringify({
      ...diagnostic,
      audit: { ...audit, firstFailure: { ...report, result: "secret" } },
    }),
  );
  await Promise.resolve();
  expect(events).toHaveLength(32);
});
