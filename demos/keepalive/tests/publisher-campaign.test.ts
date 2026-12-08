import { expect, test } from "vitest";
import {
  publisherArrivals,
  publisherCampaignConfig,
  recruitPublishers,
} from "./publisher-campaign.ts";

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

test("publisher config accepts an exact HTTPS control origin and rejects URL credentials", () => {
  const config = {
    publishers: 200,
    readerRate: 5,
    minutes: 45,
    holdMinutes: 5,
    cli: "/path/to/tnl",
    controlURL: "https://control.fixture.test",
    serviceID: "svc_fixture",
    deploymentID: "dpl_fixture",
    projectKey: "fixture",
    teamID: "tm_fixture",
    seedProfile: "/path/to/profile",
    seedPublisherID: "pub_fixture",
    certificateFingerprint: "a".repeat(64),
  };
  expect(publisherCampaignConfig.parse(config)).toEqual(config);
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
