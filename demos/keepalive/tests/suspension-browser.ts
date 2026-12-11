import type { Browser, CDPSession } from "playwright";
import {
  check,
  type PublisherFixture,
} from "../../../packages/ts/test/portable-publisher-integration/fixture.ts";
import type * as Fixture from "./suspension-fixture.ts";

declare global {
  var publisherSuspensionFixture: typeof Fixture;
}

export async function verifyPublisherSuspension(
  browser: Browser,
  origin: string,
  fixture: PublisherFixture,
) {
  const pages = await Promise.all([browser.newPage(), browser.newPage(), browser.newPage()]);
  const sessions = await Promise.all(
    pages.slice(0, 2).map((page) => page.context().newCDPSession(page)),
  );
  const failures: unknown[] = [];
  const paused = new Set<CDPSession>();
  const suspend = async (session: CDPSession) => {
    await session.send("Debugger.enable");
    const stopped = Promise.withResolvers<void>();
    const onPause = () => {
      paused.add(session);
      stopped.resolve();
    };
    session.once("Debugger.paused", onPause);
    try {
      await session.send("Debugger.pause");
      await stopped.promise;
    } finally {
      session.off("Debugger.paused", onPause);
    }
  };
  const resume = async (session: CDPSession) => {
    if (!paused.has(session)) return;
    await session.send("Debugger.resume");
    paused.delete(session);
  };
  let phase = "open";
  let result: unknown;
  let sample: Promise<Awaited<ReturnType<typeof Fixture.suspensionSample>>> | undefined;
  try {
    for (const page of pages) {
      page.on("console", (message) => {
        if (/^publisher fixture phase: [a-z-]+$/.test(message.text())) console.log(message.text());
      });
      await page.goto(origin);
      await page.waitForFunction(() => "publisherFixture" in globalThis);
      await page.evaluate(() => {
        globalThis.publisherSuspensionFixture = Reflect.get(globalThis, "publisherFixture");
      });
    }
    const [a, b, visitor] = pages;
    check(a && b && visitor, "three separate browser contexts required");
    phase = "first-host";
    const firstHost = await a.evaluate(
      (fixture) => publisherSuspensionFixture.startSuspensionHost(fixture, false),
      fixture,
    );
    phase = "second-host";
    const secondHost = await b.evaluate(
      ({ fixture, first }) => publisherSuspensionFixture.startSuspensionHost(fixture, true, first),
      { fixture, first: firstHost },
    );
    const hosts = [firstHost, secondHost];
    const seed = async (selected: number) => {
      await visitor.evaluate(
        ({ fixture, hosts }) => publisherSuspensionFixture.startSuspensionProxy(fixture, hosts),
        { fixture, hosts },
      );
      const host = hosts[selected];
      check(host, "missing selected suspension host");
      const warm = await visitor.evaluate(
        (origin) => publisherSuspensionFixture.suspensionSample(origin),
        host.origin,
      );
      check(
        warm.attempts.filter((a) => a.path === "/app.js").length === 1 &&
          warm.attempts.find((a) => a.path === "/app.js")?.targetOrigin === host.origin &&
          warm.attempts[0]?.origin !== host.origin,
        "warm proxy did not serve from its first selected host",
      );
      return selected;
    };
    phase = "seed";
    const first = await seed(0);
    const firstSession = sessions[first];
    check(firstSession, "missing first host lifecycle session");
    console.info("publisher fixture phase: keepalive-frozen-headers");
    phase = "frozen-headers";
    await suspend(firstSession);
    const beforeHeaders = await visitor.evaluate(
      (origin) => publisherSuspensionFixture.suspensionSample(origin, 3_605),
      firstHost.origin,
    );
    check(
      beforeHeaders.attempts[0]?.targetOrigin === hosts[first]?.origin &&
        beforeHeaders.attempts[0]?.origin !== hosts[first]?.origin,
      "proxy did not first try the frozen host",
    );
    check(
      beforeHeaders.attempts.some((a) => a.path === "/app.js" && a.origin !== hosts[first]?.origin),
      "frozen-host response did not come from the awake publisher",
    );
    check(
      hosts.every((host) =>
        beforeHeaders.attempts.some((attempt) => attempt.origin === host.origin),
      ),
      "unidentified shared read did not recover through both exact publishers",
    );
    await resume(firstSession);

    const second = await seed(1);
    const hostPage = pages[second],
      session = sessions[second];
    check(hostPage && session, "missing body suspension host");
    await hostPage.evaluate(() => publisherSuspensionFixture.holdSuspensionBody(true));
    console.info("publisher fixture phase: keepalive-frozen-body");
    phase = "frozen-body";
    sample = visitor.evaluate(
      (origin) => publisherSuspensionFixture.suspensionSample(origin),
      secondHost.origin,
    );
    void sample.catch(() => {});
    await hostPage.waitForFunction(() => publisherSuspensionFixture.suspensionBodyState()?.started);
    await visitor.waitForFunction(
      (origin) =>
        publisherSuspensionFixture
          .suspensionAttempts()
          .attempts.some(
            (a) => a.path === "/app.js" && a.targetOrigin === origin && a.status === 200,
          ),
      hosts[second]?.origin,
    );
    await suspend(session);
    const duringBody = await sample;
    check(
      duringBody.attempts[0]?.targetOrigin === hosts[second]?.origin &&
        duringBody.attempts.some(
          (a) => a.path === "/app.js" && a.origin === hosts[1 - second]?.origin,
        ),
      "partial-file fallback did not use the other publisher",
    );
    check(
      !duringBody.attempts.some((attempt) => attempt.origin === secondHost.origin),
      "identified shared read retried the same publisher through its exact alias",
    );
    await resume(session);
    await hostPage.evaluate(() => publisherSuspensionFixture.holdSuspensionBody(false));
    const recovered = await seed(0);
    check(recovered >= 0, "proxy did not serve again after hosts resumed");
    result = { frozenBeforeHeaders: beforeHeaders, frozenDuringBody: duringBody, resumed: true };
  } catch (error) {
    failures.push(error);
  } finally {
    const visitor = pages[2];
    if (visitor) {
      try {
        const evidence = await visitor.evaluate(() =>
          publisherSuspensionFixture.suspensionAttempts(),
        );
        console.info(
          JSON.stringify({ event: "keepalive_suspension_attempts", phase, ...evidence }),
        );
      } catch (error) {
        failures.push(error);
      }
    }
    // thaw before asking a suspended publisher to stop; cancellation alone
    // cannot run its JavaScript or join its Go/WASM owner.
    for (const outcome of await Promise.allSettled(sessions.map(resume)))
      if (outcome.status === "rejected") failures.push(outcome.reason);
    for (const outcome of await Promise.allSettled([
      sample,
      ...pages
        .slice(0, 2)
        .map((page) => page.evaluate(() => publisherSuspensionFixture.stopSuspensionHost())),
    ]))
      if (outcome.status === "rejected") failures.push(outcome.reason);
    for (const outcome of await Promise.allSettled(pages.map((page) => page.close())))
      if (outcome.status === "rejected") failures.push(outcome.reason);
  }
  if (failures.length)
    throw new AggregateError(
      failures,
      `browser publisher suspension failed during ${phase}: ${failures
        .map((error) => (error instanceof Error ? error.message : "unknown failure"))
        .join("; ")}`,
    );
  return result;
}
