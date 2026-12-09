import { expect, test } from "vitest";
import { Gossip, type Change } from "../src/peers/gossip.ts";
import { HOST_PARENT } from "../src/peers/host.ts";
import {
  ADMISSION_DEMAND_MS,
  ADMISSION_WINDOW_MS,
  HOST_TURN_MS,
  REPLACE_BEFORE_MS,
  admissionBudget,
} from "../src/policy.ts";

const now = Date.UTC(2026, 11, 8);
const release = "a".repeat(64);
function host(index: number, details: Partial<Change> = {}): Change {
  const id = String(index).padStart(22, "0");
  return {
    origin: `https://p-${"a".repeat(25)}b.${HOST_PARENT}`,
    publisherID: `pub_${id}`,
    runID: `srun_${id}`,
    runNumber: String(index),
    seq: 1,
    reportedAt: now,
    left: false,
    startingUntil: 0,
    endsAt: now + HOST_TURN_MS,
    ...details,
  };
}
function roster(records: Change[]) {
  return records.map((record) => {
    const view = new Gossip(release, record, now - ADMISSION_WINDOW_MS, record);
    for (const from of records)
      view.receive(
        { releaseID: release, startedAt: now - ADMISSION_WINDOW_MS, from, changes: [] },
        now,
      );
    return view;
  });
}

test("the budget reserves steady turnover and bounds concurrent three-minute starts", () => {
  expect(admissionBudget(1)).toEqual({ starts: 1, starting: 2 });
  expect(admissionBudget(100)).toEqual({ starts: 17, starting: 30 });
  expect(admissionBudget(200)).toEqual({ starts: 34, starting: 60 });
  expect(admissionBudget(200).starts).toBeGreaterThan(200 / 15);
});

test("a fresh publisher serves for one minute before it can invite a successor", () => {
  const record = host(1);
  const view = new Gossip(release, record, now, record);
  expect(view.maybeStart(now, 3, () => true)).toBe(false);
  expect(view.maybeStart(now + ADMISSION_WINDOW_MS - 1, 3, () => true)).toBe(false);
  expect(view.maybeStart(now + ADMISSION_WINDOW_MS, 3, () => true)).toBe(true);
});

test("a short audience spike does not survive a filled target and a new deficit", () => {
  const [view] = roster([host(1)]);
  if (!view) throw new Error("missing fixture");
  expect(view.maybeStart(now, 200, () => true)).toBe(false);
  expect(view.maybeStart(now + 10_000, 1, () => true)).toBe(false);
  expect(view.maybeStart(now + 20_000, 200, () => true)).toBe(false);
  expect(view.maybeStart(now + 20_000 + ADMISSION_DEMAND_MS - 1, 200, () => true)).toBe(false);
  expect(view.maybeStart(now + 20_000 + ADMISSION_DEMAND_MS, 200, () => true)).toBe(true);
});

test("failed offers do not spend a permit, but abandoned starts cannot refund one", () => {
  const [view] = roster([host(1)]);
  if (!view) throw new Error("missing fixture");
  expect(view.maybeStart(now, 3, () => false)).toBe(false);
  expect(view.maybeStart(now, 3, () => true)).toBe(true);
  view.cancelStart();
  expect(view.maybeStart(now + ADMISSION_WINDOW_MS - 1, 3, () => true)).toBe(false);
  expect(view.maybeStart(now + ADMISSION_WINDOW_MS, 3, () => true)).toBe(true);
  view.cancelStart();
  expect(view.maybeStart(now, 3, () => true)).toBe(false);
});

test("a coherent hundred-publisher view spends only its window budget during a flood", () => {
  const views = roster(
    Array.from({ length: 100 }, (_, index) =>
      host(index + 1, {
        origin: `https://p-${index.toString(2).replaceAll("0", "a").replaceAll("1", "b").padStart(26, "a")}.${HOST_PARENT}`,
      }),
    ),
  );
  for (const view of views) expect(view.maybeStart(now, 2_000, () => true)).toBe(false);
  let starts = 0;
  for (const at of [now + ADMISSION_DEMAND_MS, now + ADMISSION_WINDOW_MS - 1])
    for (const view of views)
      if (view.maybeStart(at, 2_000, () => true)) {
        starts++;
        view.cancelStart();
      }
  expect(starts).toBe(admissionBudget(100).starts);
});

test("known starting publishers consume the separate concurrency budget", () => {
  const records = Array.from({ length: 10 }, (_, index) =>
    host(index + 1, {
      origin: `https://p-${"a".repeat(25)}${String.fromCharCode(97 + index)}.${HOST_PARENT}`,
      startingUntil: index < 3 ? now + 180_000 : 0,
    }),
  );
  const views = roster(records);
  for (const view of views.slice(3)) {
    view.maybeStart(now, 200, () => true);
    expect(view.maybeStart(now + ADMISSION_WINDOW_MS - 1, 200, () => true)).toBe(false);
  }
});

test("an expiring donor gets priority without waiting for a new growth-demand window", () => {
  const [view] = roster([
    host(1, { endsAt: now + REPLACE_BEFORE_MS }),
    host(2, {
      origin: `https://p-${"b".repeat(26)}.${HOST_PARENT}`,
    }),
  ]);
  if (!view) throw new Error("missing fixture");
  expect(view.maybeStart(now, 200, () => true)).toBe(true);
});
