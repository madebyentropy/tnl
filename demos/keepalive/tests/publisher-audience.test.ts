import { assert, expect, test } from "vitest";
import { HEARTBEAT_MS, TAB_LEASE_MS } from "../src/peers/presence.ts";
import { pageHost } from "./page-host.ts";
import { PublisherAudience } from "./publisher-audience.ts";
import { publisherAudienceTarget } from "./publisher-campaign.ts";

const replacement = { ...pageHost, runID: "srun_bbbbbbbbbbbbbbbbbbbbbb" };

test("fixed tab slots cannot overlap requests or exceed a host's reserved capacity", () => {
  const audience = new PublisherAudience();
  audience.setTarget(500);
  const leases = Array.from({ length: 400 }, (_, index) => {
    const lease = audience.next([pageHost], index, 0);
    assert(lease);
    return lease;
  });
  expect(new Set(leases.map((lease) => lease.tab)).size).toBe(400);
  expect(audience.next([pageHost], 0, 1)).toBeUndefined();
  expect(audience.next([pageHost], 400, 1)).toBeUndefined();
  for (const lease of leases) audience.accepted(lease, 1);
  expect(audience.next([pageHost, replacement], 400, 2)?.host).toBe(replacement);
  expect(audience.next([pageHost, replacement], 0, HEARTBEAT_MS)).toBe(leases[0]);
});

test("an absent run is not counted live or reassigned before its old lease expires", () => {
  const audience = new PublisherAudience();
  audience.setTarget(1);
  const original = audience.next([pageHost], 0, 0);
  assert(original);
  audience.accepted(original, 0);
  expect(audience.snapshot([replacement], 1).live).toBe(0);
  expect(audience.next([replacement], 0, HEARTBEAT_MS)).toBeUndefined();
  const moved = audience.next([replacement], 0, TAB_LEASE_MS);
  assert(moved);
  expect(moved.tab).toBe(original.tab);
  expect(moved.host).toBe(replacement);
  expect(audience.snapshot([replacement], TAB_LEASE_MS)).toMatchObject({ live: 0, pending: 1 });
  audience.accepted(moved, TAB_LEASE_MS);
  expect(audience.snapshot([replacement], TAB_LEASE_MS).live).toBe(1);
});

test("a lost reply cannot cause duplicate audience on a replacement run", () => {
  const audience = new PublisherAudience();
  audience.setTarget(1);
  const lease = audience.next([pageHost], 0, 0);
  assert(lease);
  audience.failed(lease);
  expect(audience.snapshot([pageHost], 1).live).toBe(0);
  expect(audience.next([replacement], 0, TAB_LEASE_MS)).toBeUndefined();
  expect(audience.next([replacement], 0, TAB_LEASE_MS + 6_000)?.tab).toBe(lease.tab);
});

test("confirmed retirement waits for pending replies and cannot be revived by them", () => {
  const audience = new PublisherAudience();
  audience.setTarget(1);
  const lease = audience.next([pageHost], 0, 0);
  assert(lease);
  audience.retired(pageHost.runID);
  expect(audience.next([replacement], 0, 1)).toBeUndefined();
  audience.accepted(lease, 2);
  expect(audience.snapshot([pageHost], 2).live).toBe(0);
  expect(audience.next([replacement], 0, 3)?.host).toBe(replacement);
});

test("a smaller audience leaves excess leases to expire and keeps their UUIDs", () => {
  const audience = new PublisherAudience();
  audience.setTarget(2);
  const first = audience.next([pageHost], 0, 0);
  const second = audience.next([pageHost], 1, 0);
  assert(first && second);
  audience.accepted(first, 0);
  audience.accepted(second, 0);
  audience.setTarget(1);
  expect(audience.next([pageHost], 0, HEARTBEAT_MS)).toBe(first);
  audience.accepted(first, HEARTBEAT_MS);
  expect(audience.next([pageHost], 1, HEARTBEAT_MS)).toBeUndefined();
  expect(audience.snapshot([pageHost], TAB_LEASE_MS + 1)).toMatchObject({ records: 2, live: 1 });
  audience.setTarget(2);
  expect(audience.next([pageHost], 1, TAB_LEASE_MS + 1)).toBe(second);
});

test.each([1_350, 1_600, 2_450, 2_500])(
  "round-robin heartbeats reach %i leases without renewal starvation",
  (target) => {
    const audience = new PublisherAudience();
    const hosts = Array.from({ length: 50 }, (_, index) => ({
      ...pageHost,
      runID: `srun_${String(index).padStart(22, "a")}`,
    }));
    const tabs = new Set<string>();
    for (let slot = 0; slot < 2_500 * 12; slot++) {
      const now = (slot * HEARTBEAT_MS) / 2_500;
      audience.setTarget(publisherAudienceTarget(target, now, 600));
      const lease = audience.next(hosts, slot % 2_500, now);
      if (lease) {
        tabs.add(lease.tab);
        audience.accepted(lease, now + 300);
      }
    }
    expect(audience.snapshot(hosts, 12 * HEARTBEAT_MS)).toMatchObject({
      target,
      records: target,
      live: target,
      pending: 0,
    });
    expect(tabs.size).toBe(target);
  },
);
