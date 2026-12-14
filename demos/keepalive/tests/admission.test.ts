import { expect, test } from "vitest";
import { Gossip, type Change } from "../src/peers/gossip.ts";
import type { AdmissionDecision } from "../src/peers/admission.ts";
import { admissionObserver } from "../src/peers/admission-observer.ts";
import { HOST_PARENT } from "../src/peers/host.ts";
import {
  ADMISSION_DEMAND_MS,
  ADMISSION_WINDOW_MS,
  HOST_TURN_MS,
  REPLACE_BEFORE_MS,
  STARTUP_MARGIN_MS,
  STARTUP_MS,
  admissionBudget,
  admissionPriority,
  canInvite,
} from "../src/policy.ts";

const now = Date.UTC(2026, 11, 8);
const release = "a".repeat(64);
function host(index: number, details: Partial<Change> = {}): Change {
  const id = String(index).padStart(22, "0");
  return {
    origin: `https://p-${index.toString(2).replaceAll("0", "a").replaceAll("1", "b").padStart(26, "a")}.${HOST_PARENT}`,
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
function roster(
  records: Change[],
  joinedAt: (record: Change) => number = () => now - ADMISSION_WINDOW_MS,
) {
  const views = records.map((record) => {
    const view = new Gossip(release, record, joinedAt(record), record);
    view.confirmStart(record.startingUntil);
    return view;
  });
  const reports = views.map((view) => view.message(now));
  for (const view of views) for (const report of reports) view.receive(report, now);
  return views;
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

test("admission observations identify gates without changing permits or failed offers", () => {
  const record = host(1);
  const view = new Gossip(release, record, now - ADMISSION_WINDOW_MS, record);
  const decisions: AdmissionDecision[] = [];
  const observe = (value: AdmissionDecision) => {
    decisions.push(value);
    throw new Error("private observer");
  };
  expect(
    view.maybeStart(
      now,
      3,
      () => false,
      () => 0,
      observe,
    ),
  ).toBe(false);
  expect(
    view.maybeStart(
      now,
      3,
      () => true,
      () => 0,
      observe,
    ),
  ).toBe(true);
  expect(
    view.maybeStart(
      now + 1,
      3,
      () => true,
      () => 0,
      observe,
    ),
  ).toBe(false);
  expect(decisions.map(({ reason }) => reason)).toEqual([
    "offer_unavailable",
    "offered",
    "cooldown",
  ]);
  expect(decisions[1]).toMatchObject({
    hosts: 1,
    ready: 1,
    starting: 0,
    startsBudget: 1,
    startingBudget: 2,
    rank: 0,
  });
});

test("admission polling produces bounded aggregate observations and a final flush", () => {
  const rows: object[] = [];
  const observer = admissionObserver((value) => {
    rows.push(value);
  });
  const decision = { reason: "not_selected", target: 200, window: 1 } as const;
  for (let i = 0; i < 10_000; i++) observer.record(now + i, decision);
  expect(rows).toHaveLength(1);
  observer.flush(now + 10_000);
  expect(rows).toHaveLength(2);
  expect(rows[1]).toMatchObject({
    sequence: 2,
    polls: 10_000,
    counts: [{ reason: "not_selected", count: 9_999 }],
    last: decision,
  });
  observer.flush(now + 10_001);
  expect(rows).toHaveLength(2);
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

test.each(["too new", "too late"] as const)(
  "donors that are %s do not occupy every invitation position",
  (reason) => {
    const records = Array.from({ length: 100 }, (_, index) => host(index + 1));
    const budget = admissionBudget(records.length);
    const window = Math.floor(now / ADMISSION_WINDOW_MS);
    const blocked = new Set(
      [...records]
        .sort(
          (left, right) =>
            admissionPriority(left.publisherID, window) -
            admissionPriority(right.publisherID, window),
        )
        .slice(0, budget.starts)
        .map((record) => record.publisherID),
    );
    const mixed = records.map((record) =>
      reason === "too late" && blocked.has(record.publisherID)
        ? { ...record, endsAt: now + 170_000 }
        : record,
    );
    const views = roster(mixed, (record) =>
      reason === "too new" && blocked.has(record.publisherID) ? now : now - ADMISSION_WINDOW_MS,
    );
    const offered: string[] = [];
    for (let elapsed = 0; elapsed < ADMISSION_WINDOW_MS; elapsed += 1_000)
      for (const [index, view] of views.entries()) {
        const record = mixed[index];
        if (record === undefined) throw new Error("missing record");
        const at = now + elapsed;
        if (!canInvite(at, record.endsAt ?? Infinity)) continue;
        if (
          view.maybeStart(at, 200, () => {
            offered.push(record.publisherID);
            return true;
          })
        )
          view.cancelStart();
      }
    expect(offered).toHaveLength(budget.starts);
    expect(new Set(offered).size).toBe(budget.starts);
    expect(offered.some((id) => blocked.has(id))).toBe(false);
  },
);

test("crossing the replacement warning does not rotate a second set of permits mid-window", () => {
  const records = Array.from({ length: 100 }, (_, index) =>
    host(index + 1, {
      endsAt: now + REPLACE_BEFORE_MS + (index < 50 ? 45_000 : HOST_TURN_MS),
    }),
  );
  const views = roster(records);
  let starts = 0;
  for (let elapsed = 0; elapsed < ADMISSION_WINDOW_MS; elapsed += 1_000)
    for (const view of views)
      if (view.maybeStart(now + elapsed, 200, () => true)) {
        starts++;
        view.cancelStart();
      }
  expect(starts).toBe(admissionBudget(records.length).starts);
});

test("the selected donor must still have enough time when a late poll arrives", () => {
  const [view] = roster([host(1, { endsAt: now + STARTUP_MS + STARTUP_MARGIN_MS })]);
  if (!view) throw new Error("missing fixture");
  const offer = () => {
    throw new Error("expired donor must not offer");
  };
  expect(view.maybeStart(now + 1, 3, offer)).toBe(false);
});

test("a donor can use the exact startup bound at its scheduled slot", () => {
  const [view] = roster([host(1, { endsAt: now + STARTUP_MS + STARTUP_MARGIN_MS })]);
  if (!view) throw new Error("missing fixture");
  expect(view.maybeStart(now, 3, () => true)).toBe(true);
});

test("newly eligible donors do not take positions already spent earlier in the minute", () => {
  const records = Array.from({ length: 100 }, (_, index) => host(index + 1));
  const views = roster(records, (record) =>
    Number(record.runNumber) <= 50 ? now - 15_000 : now - ADMISSION_WINDOW_MS,
  );
  let starts = 0;
  for (let elapsed = 0; elapsed < ADMISSION_WINDOW_MS; elapsed += 1_000)
    for (const view of views)
      if (view.maybeStart(now + elapsed, 200, () => true)) {
        starts++;
        view.cancelStart();
      }
  expect(starts).toBe(admissionBudget(records.length).starts);
});

test("donors losing their startup margin mid-window do not reassign spent positions", () => {
  const records = Array.from({ length: 100 }, (_, index) =>
    host(index + 1, {
      endsAt: now + (index < 50 ? STARTUP_MS + STARTUP_MARGIN_MS + 45_000 : HOST_TURN_MS),
    }),
  );
  const views = roster(records);
  let starts = 0;
  for (let elapsed = 0; elapsed < ADMISSION_WINDOW_MS; elapsed += 1_000)
    for (const view of views)
      if (view.maybeStart(now + elapsed, 200, () => true)) {
        starts++;
        view.cancelStart();
      }
  expect(starts).toBe(admissionBudget(records.length).starts);
});
