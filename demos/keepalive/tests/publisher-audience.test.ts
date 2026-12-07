import { assert, expect, test } from "vitest";
import { HEARTBEAT_MS, TAB_LEASE_MS } from "../src/peers/presence.ts";
import { pageHost } from "./page-host.ts";
import { PublisherAudience } from "./publisher-audience.ts";

test("pending renewals cannot duplicate leases or exceed a host's reserved capacity", () => {
  const audience = new PublisherAudience();
  audience.setTarget(500);
  const leases = Array.from({ length: 400 }, () => {
    const lease = audience.next([pageHost], 0);
    assert(lease);
    return lease;
  });
  expect(new Set(leases.map((lease) => lease.tab)).size).toBe(400);
  expect(audience.next([pageHost], 0)).toBeUndefined();
  for (const lease of leases) audience.accepted(lease, 0);
  expect(audience.next([pageHost], HEARTBEAT_MS - 1)).toBeUndefined();
  const second = { ...pageHost, runID: "srun_bbbbbbbbbbbbbbbbbbbbbb" };
  const newcomer = audience.next([pageHost, second], 1);
  assert(newcomer);
  expect(newcomer.host).toBe(second);
  const renewed = audience.next([pageHost, second], HEARTBEAT_MS);
  assert(renewed);
  expect(renewed).toBe(leases[0]);
  expect(audience.next([pageHost, second], HEARTBEAT_MS)).toBe(leases[1]);
});

test("a removed run's lease is not reassigned until its previous authority expires", () => {
  const audience = new PublisherAudience();
  audience.setTarget(1);
  const original = audience.next([pageHost], 0);
  assert(original);
  audience.accepted(original, 0);
  const replacement = { ...pageHost, runID: "srun_bbbbbbbbbbbbbbbbbbbbbb" };
  expect(audience.next([replacement], HEARTBEAT_MS)).toBeUndefined();
  const moved = audience.next([replacement], TAB_LEASE_MS);
  assert(moved);
  expect(moved.tab).toBe(original.tab);
  expect(moved.host).toBe(replacement);
  expect(audience.snapshot(TAB_LEASE_MS)).toMatchObject({ records: 1, live: 0, pending: 1 });
  audience.accepted(moved, TAB_LEASE_MS);
  expect(audience.snapshot(TAB_LEASE_MS).live).toBe(1);
});

test("verified retirement requires joined presence requests before making leases movable", () => {
  const audience = new PublisherAudience();
  audience.setTarget(1);
  const lease = audience.next([pageHost], 0);
  assert(lease);
  expect(() => audience.retired(pageHost.runID)).toThrow();
  audience.accepted(lease, 0);
  audience.retired(pageHost.runID);
  const replacement = { ...pageHost, runID: "srun_bbbbbbbbbbbbbbbbbbbbbb" };
  expect(audience.next([replacement], 1)?.host).toBe(replacement);
});
