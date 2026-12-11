import { expect, test } from "vitest";
import { campaignDiagnostic, campaignTurnEvidence } from "./campaign-diagnostics.ts";
import { HTTPFailure } from "../src/network.ts";
import { ConfirmationFailure } from "../src/peers/confirmation.ts";
import { safeCauses } from "../src/diagnostics.ts";
import { canInvite, STARTUP_MARGIN_MS, STARTUP_MS, startupDeadline } from "../src/policy.ts";
import { retirePublisherSlot } from "./publisher-campaign.ts";
import type { Host } from "../src/peers/host.ts";

test("invitations reserve the existing startup window without extending a donor", () => {
  const now = 1000;
  for (const remaining of [0, 1000, 6000, STARTUP_MS + STARTUP_MARGIN_MS - 1])
    expect(canInvite(now, now + remaining)).toBe(false);
  expect(canInvite(now, now + STARTUP_MS + STARTUP_MARGIN_MS)).toBe(true);
  const ends = now + STARTUP_MS + STARTUP_MARGIN_MS;
  expect(startupDeadline(now, ends)).toBe(now + STARTUP_MS - STARTUP_MARGIN_MS);
  expect(startupDeadline(ends - 1000, ends)).toBe(ends - STARTUP_MARGIN_MS);
});

test("campaign records validate publisher observations and never retain invitation tokens", () => {
  const runID = `srun_${"A".repeat(22)}`;
  expect(
    campaignDiagnostic({ type: "retiring", runID, requestedAt: 1000, reason: "replacement" }),
  ).toEqual({
    type: "retiring",
    runID,
    requestedAt: 1000,
    reason: "replacement",
  });
  expect(
    campaignDiagnostic({ type: "retiring", runID, requestedAt: 1000, reason: "secret" }),
  ).toBeUndefined();
  expect(
    campaignTurnEvidence({
      invitation: {
        donorRunID: runID,
        donorEndsAt: 10000,
        startupEndsAt: 8000,
        invitation: "secret",
      },
      publisherDiagnostic: { type: "failed", raw: "secret" },
    }),
  ).toEqual({});
  expect(
    campaignTurnEvidence({
      invitation: { donorRunID: runID, donorEndsAt: 10000, startupEndsAt: 8000 },
    }),
  ).toEqual({
    invitation: { donorRunID: runID, donorEndsAt: 10000, startupEndsAt: 8000 },
  });
});

test("confirmation retains its original cause and approved stage/status", () => {
  const original = new HTTPFailure(403);
  const failure = new ConfirmationFailure("reverse_proof", original);
  expect(failure.cause).toBe(original);
  expect(failure.code).toBe("keepalive.confirmation");
  expect(failure.retryable).toBe(false);
  expect(safeCauses(failure)).toEqual([
    { name: "Error", confirmationStage: "reverse_proof" },
    { name: "Error", status: 403 },
  ]);
});

test("campaign admission evidence accepts only bounded decision counts", () => {
  const value = {
    type: "admission_diagnostic",
    runID: `srun_${"A".repeat(22)}`,
    diagnostic: {
      at: 1000,
      sequence: 1,
      polls: 32,
      last: { reason: "young", target: 200, window: 1 },
      counts: [{ reason: "young", count: 32 }],
    },
  };
  expect(campaignDiagnostic(value)).toEqual(value);
  expect(
    campaignDiagnostic({ ...value, diagnostic: { ...value.diagnostic, credential: "secret" } }),
  ).toBeUndefined();
});

test("retirement stops only new selection of its exact run and survives an early notice", () => {
  const host: Host = {
    origin: "https://fixture.test",
    publisherID: `pub_${"A".repeat(22)}`,
    runID: `srun_${"A".repeat(22)}`,
    runNumber: "1",
  };
  const slot: { host?: Host; startupVerified: boolean; retiringRunID?: string } = {
    host,
    startupVerified: true,
  };
  expect(retirePublisherSlot(slot, `srun_${"B".repeat(22)}`)).toBe(false);
  expect(slot.host).toBe(host);
  expect(retirePublisherSlot(slot, host.runID)).toBe(true);
  expect(slot.host).toBeUndefined();
  expect(slot.startupVerified).toBe(false);
  expect(slot.retiringRunID).toBe(host.runID);
  expect(retirePublisherSlot(slot, host.runID)).toBe(false);
  const early = { startupVerified: false };
  expect(retirePublisherSlot(early, host.runID)).toBe(false);
  expect(early).toMatchObject({ retiringRunID: host.runID });
  // in-flight probe owners retain their original host value and outcome.
  expect(host.runID).toBe(slot.retiringRunID);
});
