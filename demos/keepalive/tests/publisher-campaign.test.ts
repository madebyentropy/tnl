import { expect, test } from "vitest";
import {
  campaignLease,
  publisherArrivals,
  publisherAudienceTarget,
  publisherCampaignConfig,
  publisherRoundRobin,
  publisherStartPacer,
  publisherWorkerPlan,
  publisherWorkerPlanFailure,
  PublisherWorkerPlanError,
  recruitPublishers,
} from "./publisher-campaign.ts";

test("west-only publisher workers retain the full target and aggregate reader rate", () => {
  const workers = Array.from({ length: 4 }, () => ({ region: "us-west-1", capacity: 50 }));
  const plan = publisherWorkerPlan(200, workers);
  expect(plan.allocations.map((worker) => worker.slots)).toEqual([50, 50, 50, 50]);
  expect(plan.allocations.map((worker) => 5 * worker.readerShare)).toEqual([
    1.25, 1.25, 1.25, 1.25,
  ]);
  expect(plan.allocations.reduce((total, worker) => total + worker.audience, 0)).toBe(10_000);
});

test("west-only allocation distributes an uneven total across workers", () => {
  const plan = publisherWorkerPlan(101, [
    { region: "us-west-1", capacity: 50 },
    { region: "us-west-1", capacity: 50 },
    { region: "us-west-1", capacity: 50 },
  ]);
  expect(plan.allocations).toEqual([
    { slots: 34, audience: 1_700, readerShare: 1 / 3 },
    { slots: 34, audience: 1_700, readerShare: 1 / 3 },
    { slots: 33, audience: 1_650, readerShare: 1 / 3 },
  ]);
});

test("150-slot limits leave the target at 200 and the explicit audience at 10,000", () => {
  const workers = Array.from({ length: 4 }, () => ({ region: "us-west-1", capacity: 150 }));
  const plan = publisherWorkerPlan(200, workers, 10_000);
  expect(plan.allocations.map((worker) => worker.slots)).toEqual([50, 50, 50, 50]);
  expect(plan.allocations.map((worker) => worker.audience)).toEqual([2_500, 2_500, 2_500, 2_500]);
  expect(plan.allocations.reduce((total, worker) => total + 5 * worker.readerShare, 0)).toBe(5);
  expect(publisherWorkerPlan(200, workers.slice(0, 2), 10_000).allocations).toEqual([
    { slots: 100, audience: 5_000, readerShare: 0.5 },
    { slots: 100, audience: 5_000, readerShare: 0.5 },
  ]);
  const changedSlots = publisherWorkerPlan(220, workers, 10_000);
  expect(changedSlots.allocations.map((worker) => worker.slots)).toEqual([55, 55, 55, 55]);
  expect(changedSlots.allocations.map((worker) => worker.audience)).toEqual([
    2_500, 2_500, 2_500, 2_500,
  ]);
});

test("an explicit audience splits exactly, including fewer leases than workers", () => {
  const workers = Array.from({ length: 3 }, () => ({ region: "us-west-1", capacity: 150 }));
  for (const [audience, expected] of [
    [10_000, [3_334, 3_333, 3_333]],
    [2, [1, 1, 0]],
    [0, [0, 0, 0]],
  ] as const) {
    const plan = publisherWorkerPlan(200, workers, audience);
    expect(plan.allocations.map((worker) => worker.audience)).toEqual(expected);
    expect(plan.allocations.reduce((total, worker) => total + worker.audience, 0)).toBe(audience);
  }
});

test("invalid explicit audiences retain the validation cause and a safe classification", () => {
  const workers = [{ region: "us-west-1", capacity: 150 }];
  for (const audience of [-1, 0.5, Infinity, NaN]) {
    try {
      publisherWorkerPlan(100, workers, audience);
      throw new Error("expected audience failure");
    } catch (cause) {
      expect(cause).toBeInstanceOf(PublisherWorkerPlanError);
      expect(cause).toMatchObject({
        code: "keepalive.campaign_audience_invalid",
        classification: "invalid",
        retryable: false,
        cause: expect.any(Error),
      });
      expect(publisherWorkerPlanFailure(cause)).toEqual({
        code: "keepalive.campaign_audience_invalid",
        classification: "invalid",
        retryable: false,
        message: "the campaign audience must be a nonnegative integer",
      });
    }
  }
});

test("a campaign rejects insufficient or missing declared worker capacity before startup", () => {
  for (const [workers, code] of [
    [[{ region: "us-west-1", capacity: 50 }], "keepalive.campaign_capacity_exceeded"],
    [[{ region: "us-west-1", capacity: 150 }], "keepalive.campaign_capacity_exceeded"],
    [[{ region: "us-west-1" }], "keepalive.campaign_workers_invalid"],
    [[{ region: "us-east-1", capacity: 200 }], "keepalive.campaign_workers_invalid"],
    [
      [
        { region: "us-west-1", capacity: 100 },
        { region: "us-east-1", capacity: 100 },
      ],
      "keepalive.campaign_workers_invalid",
    ],
    [[{ region: "eu-central-1", capacity: 200 }], "keepalive.campaign_workers_invalid"],
    [[], "keepalive.campaign_workers_invalid"],
  ] as const) {
    try {
      publisherWorkerPlan(200, workers);
      throw new Error("expected allocation failure");
    } catch (cause) {
      expect(cause).toBeInstanceOf(PublisherWorkerPlanError);
      expect(cause).toMatchObject({ code, classification: "invalid", retryable: false });
      expect(publisherWorkerPlanFailure(cause)).toMatchObject({
        code,
        classification: "invalid",
        retryable: false,
      });
    }
  }
});

test("worker plan error reporting keeps the original cause private and unchanged", () => {
  const cause = new Error("fixture private worker data");
  const error = new PublisherWorkerPlanError("keepalive.campaign_workers_invalid", { cause });
  expect(error.cause).toBe(cause);
  expect(publisherWorkerPlanFailure(error)).toEqual({
    code: "keepalive.campaign_workers_invalid",
    classification: "invalid",
    retryable: false,
    message: "publisher workers must run in us-west-1 with a declared browser capacity",
  });
  expect(JSON.stringify(publisherWorkerPlanFailure(cause))).not.toContain(cause.message);
  const audienceError = new PublisherWorkerPlanError("keepalive.campaign_audience_invalid", {
    cause,
  });
  expect(audienceError.cause).toBe(cause);
  expect(publisherWorkerPlanFailure(audienceError)).toEqual({
    code: "keepalive.campaign_audience_invalid",
    classification: "invalid",
    retryable: false,
    message: "the campaign audience must be a nonnegative integer",
  });
  expect(JSON.stringify(publisherWorkerPlanFailure(audienceError))).not.toContain(cause.message);
});

test("initial starts and retries share one paced queue without catch-up bursts", async () => {
  let now = 0;
  let sleeps = 0;
  const starts: number[] = [];
  const pace = publisherStartPacer(
    3_000,
    () => now,
    async (ms) => {
      now += ms;
      if (++sleeps === 2) now += 10_000;
    },
  );
  const signal = new AbortController().signal;
  await Promise.all(
    Array.from({ length: 3 }, async () => {
      await pace(signal);
      starts.push(now);
    }),
  );
  expect(starts).toEqual([0, 13_000, 16_000]);
  await pace(signal);
  expect(now).toBe(19_000);
});

test("cancellation joins paced starts without issuing queued attempts", async () => {
  const lifetime = new AbortController();
  const held = Promise.withResolvers<void>();
  let sleeps = 0;
  const pace = publisherStartPacer(3_000, Date.now, async () => {
    sleeps++;
    await held.promise;
  });
  const joined = Promise.allSettled(Array.from({ length: 3 }, () => pace(lifetime.signal)));
  await Promise.resolve();
  lifetime.abort();
  held.resolve();
  expect((await joined).map((result) => result.status)).toEqual([
    "rejected",
    "rejected",
    "rejected",
  ]);
  expect(sleeps).toBe(1);
});

test("paced slots alternate regions and workers, including uneven groups", () => {
  const workers = publisherRoundRobin([
    ["east-a", "east-b"],
    ["west-a", "west-b"],
  ]);
  expect(workers).toEqual(["east-a", "west-a", "east-b", "west-b"]);
  expect(publisherRoundRobin(workers.map((worker) => [`${worker}-0`, `${worker}-1`]))).toEqual([
    "east-a-0",
    "west-a-0",
    "east-b-0",
    "west-b-0",
    "east-a-1",
    "west-a-1",
    "east-b-1",
    "west-b-1",
  ]);
  expect(publisherRoundRobin([[1, 3], [2]])).toEqual([1, 2, 3]);
});

test("synthetic audience follows a fixed timetable, not publisher count", () => {
  expect(publisherAudienceTarget(2_500, -1, 600)).toBe(0);
  expect(publisherAudienceTarget(2_500, 0, 600)).toBe(0);
  expect(publisherAudienceTarget(2_500, 300_000, 600)).toBe(1_250);
  expect(publisherAudienceTarget(2_500, 600_000, 600)).toBe(2_500);
  expect(publisherAudienceTarget(2_500, 900_000, 600)).toBe(2_500);
});

test("reader arrivals continue past a stalled request and cancellation joins it", async () => {
  const lifetime = new AbortController();
  const held = Promise.withResolvers<void>();
  const next = Promise.withResolvers<void>();
  let joined = false;
  let issued = 0;
  const work = publisherArrivals(
    100,
    Date.now(),
    lifetime.signal,
    async () => {
      if (++issued === 1) await held.promise;
      else next.resolve();
    },
    () => {},
  ).then(() => {
    joined = true;
  });
  try {
    await next.promise;
    lifetime.abort();
    await Promise.resolve();
    expect(joined).toBe(false);
  } finally {
    lifetime.abort();
    held.resolve();
    await work;
  }
  expect(joined).toBe(true);
});

test("a late generator records missed reads without sending a catch-up burst", async () => {
  const lifetime = new AbortController();
  const issued: number[] = [];
  let skipped = 0;
  await publisherArrivals(
    10,
    Date.now() - 10_000,
    lifetime.signal,
    async (slot) => {
      issued.push(slot);
      lifetime.abort();
    },
    (count) => {
      skipped += count;
    },
  );
  expect(issued).toHaveLength(1);
  expect(skipped).toBeGreaterThanOrEqual(100);
  expect(issued[0]).toBe(skipped);
});

test("arrival owner failures retain their cause and stop further work", async () => {
  const cause = new Error("fixture reader owner failure");
  await expect(
    publisherArrivals(
      100,
      Date.now(),
      new AbortController().signal,
      async () => {
        throw cause;
      },
      () => {},
    ),
  ).rejects.toMatchObject({ errors: [cause] });
});

test("capture only app leases scoped to the campaign team and one environment", () => {
  const scope = { teamID: "tm_fixture", environmentID: "dpl_fixture" };
  const assignment = { environment_id: scope.environmentID, grant_id: "private" };
  const lease = {
    team_id: scope.teamID,
    display_id: "p-abcdefghijkl",
    publisher_identity_id: "pub_" + "a".repeat(22),
    assignments: [assignment],
  };
  const parsed = campaignLease(scope, lease);
  expect(parsed.assignments).toEqual([{ environment_id: scope.environmentID }]);
  for (const invalid of [
    { team_id: "tm_other" },
    { assignments: [] },
    { assignments: [assignment, assignment] },
    { assignments: [{ environment_id: "dpl_other" }] },
    { display_id: lease.publisher_identity_id },
  ])
    expect(() => campaignLease(scope, { ...lease, ...invalid })).toThrow();
});

test("publisher config accepts an exact HTTPS control origin and rejects URL credentials", () => {
  const config = {
    browserBuild: { releaseID: "a".repeat(64), publisherRevision: "b".repeat(40) },
    publishers: 200,
    readerRate: 5,
    minutes: 45,
    holdMinutes: 5,
    controlTokenFile: "/private/control-token",
    controlURL: "https://control.fixture.test",
    serviceID: "svc_fixture",
    integrationID: "int_fixture",
    environmentID: "dpl_fixture",
    teamID: "tm_fixture",
    seedProfile: "/path/to/profile",
    certificateFingerprint: "a".repeat(64),
  };
  expect(publisherCampaignConfig.parse(config)).toEqual(config);
  expect(() =>
    publisherCampaignConfig.parse({ ...config, seedPublisherID: "pub_fixture" }),
  ).toThrow();
  expect(publisherCampaignConfig.parse({ ...config, audience: 10_000 })).toMatchObject({
    audience: 10_000,
  });
  for (const audience of [-1, 0.5, Infinity])
    expect(() => publisherCampaignConfig.parse({ ...config, audience })).toThrow();
  expect(() => publisherCampaignConfig.parse({ ...config, browserBuild: undefined })).toThrow();
  for (const controlURL of [
    "http://control.fixture.test",
    "https://user:secret@control.fixture.test",
    "https://control.fixture.test/path",
  ])
    expect(() => publisherCampaignConfig.parse({ ...config, controlURL })).toThrow();
});

test("a stalled start does not delay refill, failures retry, and cancellation joins starts", async () => {
  const lifetime = new AbortController();
  const held = Promise.withResolvers<void>();
  const refilled = Promise.withResolvers<void>();
  const failures: unknown[] = [];
  const failure = new Error("fixture startup failure");
  let reservations = 0;
  let joined = false;
  const work = recruitPublishers({
    concurrency: 2,
    signal: lifetime.signal,
    reserve: () => (reservations < 4 ? ++reservations : undefined),
    start: async (turn) => {
      if (turn === 1) await held.promise;
      if (turn === 2) throw failure;
      if (turn === 4) refilled.resolve();
    },
    failed: (cause) => failures.push(cause),
  }).then(() => {
    joined = true;
  });
  try {
    await refilled.promise;
    expect(reservations).toBe(4);
    expect(failures).toEqual([failure]);
    lifetime.abort();
    await Promise.resolve();
    expect(joined).toBe(false);
  } finally {
    lifetime.abort();
    held.resolve();
    await work;
  }
  expect(joined).toBe(true);
});

test("reservations bound each region including pending starts", async () => {
  const lifetime = new AbortController();
  const reserved = [0, 0];
  const complete = Promise.withResolvers<void>();
  const held = Promise.withResolvers<void>();
  const work = recruitPublishers({
    concurrency: 16,
    signal: lifetime.signal,
    reserve: () => {
      const region = reserved.findIndex((count) => count < 3);
      if (region < 0) return undefined;
      reserved[region] = (reserved[region] ?? 0) + 1;
      return region;
    },
    start: async () => {
      if (reserved[0] === 3 && reserved[1] === 3) complete.resolve();
      await held.promise;
    },
    failed: () => {
      throw new Error("unexpected failure");
    },
  });
  try {
    await complete.promise;
    expect(reserved).toEqual([3, 3]);
  } finally {
    lifetime.abort();
    held.resolve();
    await work;
  }
});

test("an owner failure cancels siblings and retains the cause", async () => {
  const cause = new Error("fixture reservation failure");
  const lifetime = new AbortController();
  let calls = 0;
  await expect(
    recruitPublishers({
      concurrency: 2,
      signal: lifetime.signal,
      reserve: () => {
        if (++calls === 2) throw cause;
        return calls;
      },
      start: async (_turn, signal) => {
        if (!signal.aborted)
          await new Promise<void>((resolve) =>
            signal.addEventListener("abort", () => resolve(), { once: true }),
          );
      },
      failed: () => {},
    }),
  ).rejects.toMatchObject({ errors: [cause] });
});

test("failed attempts do not exhaust recruitment while the owner still permits starts", async () => {
  const lifetime = new AbortController();
  let attempts = 0;
  let failures = 0;
  const work = recruitPublishers({
    concurrency: 1,
    signal: lifetime.signal,
    reserve: () => ++attempts,
    start: async (attempt) => {
      if (attempt <= 1200) throw new Error("fixture transient failure");
      lifetime.abort();
    },
    failed: () => failures++,
    sleep: async () => {},
  });
  try {
    await work;
    expect(attempts).toBe(1201);
    expect(failures).toBe(1200);
  } finally {
    lifetime.abort();
    await work;
  }
});
