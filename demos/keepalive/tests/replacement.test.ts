import { expect, it, vi } from "vitest";
import {
  checkUpload,
  peerServer,
  readInviterCertificate,
  releaseInvitation,
  waitForWork,
} from "../src/peers/http.ts";
import {
  ADMISSION_WINDOW_MS,
  INVITATION_ACK_MS,
  STARTUP_MS,
  STARTUP_MARGIN_MS,
  UPLOAD_BYTES,
} from "../src/policy.ts";
import { INVITATION_PATH, READY_HEADER } from "../src/enrollment.ts";
import { Gossip, parseMessage } from "../src/peers/gossip.ts";
import { HOST_PARENT, PEERS_PATH, type Host } from "../src/peers/host.ts";
import { InvitationUnavailable } from "../src/peers/invitation.ts";

it("allows five seconds at the donor plus time for the request to reach it", async () => {
  vi.useFakeTimers();
  vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    const timeout = new AbortController();
    setTimeout(() => timeout.abort(new DOMException("timeout", "TimeoutError")), ms);
    return timeout.signal;
  });
  const origin = "https://keepthisalive.com";
  const release = "a".repeat(64);
  const host = {
    origin: `https://p-${"a".repeat(26)}.${HOST_PARENT}`,
    publisherID: `pub_${"A".repeat(22)}`,
    runID: `srun_${"A".repeat(22)}`,
    runNumber: "1",
  };
  const lifetime = new AbortController();
  const donor = peerServer(release, [origin], async () => new Response(), lifetime.signal);
  let bodyDelay = 5_001;
  let attempts = 0;
  vi.stubGlobal("fetch", async (url: URL, init: RequestInit) => {
    const headers = new Headers(init.headers);
    headers.set("Origin", origin);
    if (url.pathname !== "/__keepalive/upload")
      return donor.fetch(new Request(url, { ...init, headers }));
    attempts++;
    await new Promise<void>((ok) => setTimeout(ok, 900));
    init.signal?.throwIfAborted();
    let timer: ReturnType<typeof setTimeout>;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(UPLOAD_BYTES / 2));
        timer = setTimeout(() => {
          controller.enqueue(new Uint8Array(UPLOAD_BYTES / 2));
          controller.close();
        }, bodyDelay);
      },
      cancel() {
        clearTimeout(timer);
      },
    });
    const reply = await donor.fetch(
      new Request(url, { ...init, headers, body, duplex: "half" } as RequestInit),
    );
    init.signal?.throwIfAborted();
    return reply;
  });
  try {
    await donor.start(
      host,
      Date.now() - ADMISSION_WINDOW_MS,
      undefined,
      undefined,
      () => {},
      () => false,
    );
    const invitation = await waitForWork(host, lifetime.signal);
    expect(invitation).toBeTruthy();
    if (invitation === null) throw new Error("expected invitation");
    const slow = checkUpload(host, invitation, lifetime.signal);
    await vi.advanceTimersByTimeAsync(900 + bodyDelay);
    expect(await slow).toBe(false);
    bodyDelay = 4_800;
    const healthy = checkUpload(host, invitation, lifetime.signal);
    await vi.advanceTimersByTimeAsync(900 + bodyDelay);
    expect(await healthy).toBe(true);
    expect(attempts).toBe(2);
  } finally {
    lifetime.abort();
    await donor.stop();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    vi.useRealTimers();
  }
});

it.each([false, true])(
  "confirms the exact replacement run (lost upload and confirmation replies: %s)",
  verifyReplacement,
  8_000,
);

async function verifyReplacement(lost: boolean) {
  const release = "a".repeat(64);
  const lifetime = new AbortController();
  const proxyOrigin = "https://keepthisalive.com";
  const host = (name: "a" | "b", id: string): Host => ({
    origin: `https://p-${name.repeat(26)}.${HOST_PARENT}`,
    publisherID: `pub_${id.repeat(22)}`,
    runID: `srun_${id.repeat(22)}`,
    runNumber: id,
  });
  const a = host("a", "1");
  const b = host("b", "2");
  const bundle = {
    certificate: { certificatePEM: "fixture certificate", privateKeyPEM: "fixture key" },
    expiresAt: Date.now() + STARTUP_MS + 60_000,
  };
  const serve = async () => new Response("keepalive");
  const server = () =>
    peerServer(release, [proxyOrigin], serve, lifetime.signal, async () => bundle);
  const first = server();
  const second = server();
  const hosts = new Map([
    [a.origin, first],
    [b.origin, second],
  ]);
  const directCheck = vi.fn();
  const checking = Promise.withResolvers<void>();
  const checked = Promise.withResolvers<void>();
  let confirmations = 0;
  let uploads = 0;
  vi.stubGlobal("fetch", async (url: URL, init: RequestInit) => {
    const headers = new Headers(init.headers);
    headers.set("Origin", proxyOrigin);
    const request = new Request(url, { ...init, headers });
    const target = hosts.get(url.origin);
    if (target !== undefined) {
      if (url.origin === b.origin && request.method === "GET") {
        directCheck();
        checking.resolve();
        await checked.promise;
      }
      const reply = await target.fetch(request);
      if (url.origin === a.origin && request.method === "POST" && reply.ok) {
        if (url.pathname === PEERS_PATH && headers.has(READY_HEADER)) {
          confirmations++;
          if (lost && confirmations === 1) {
            expect(first.replacementReady).toBe(true);
            expect(first.confirmingHandoff).toBe(true);
            throw new TypeError("the donor accepted but the reply was lost");
          }
        }
        if (url.pathname === "/__keepalive/upload") {
          uploads++;
          if (lost && uploads === 1) throw new TypeError("upload passed but the reply was lost");
        }
      }
      return reply;
    }
    throw new Error("unexpected request outside peers");
  });
  try {
    const offeredAt = Math.floor(Date.now() / ADMISSION_WINDOW_MS) * ADMISSION_WINDOW_MS;
    const clock = vi.spyOn(Date, "now").mockReturnValue(offeredAt);
    await first.start(
      a,
      offeredAt - ADMISSION_WINDOW_MS,
      undefined,
      undefined,
      () => {},
      () => true,
    );
    const abandoned = await waitForWork(a, lifetime.signal);
    expect(abandoned).not.toBeNull();
    expect(first.pendingHandoff).toBe(true);
    clock.mockReturnValue(offeredAt + INVITATION_ACK_MS - 1);
    expect(await waitForWork(a, lifetime.signal)).toBeNull();
    clock.mockReturnValue(offeredAt + ADMISSION_WINDOW_MS + 1);
    const offers = await Promise.all([
      waitForWork(a, lifetime.signal),
      waitForWork(a, lifetime.signal),
    ]);
    expect(offers.filter((v) => v === null)).toHaveLength(1);
    const invitation = offers.find((v) => v !== null);
    if (!invitation) throw new Error("Expected a hosting invitation.");
    expect(invitation).not.toBe(abandoned);
    const confirm = () =>
      first.fetch(
        new Request(new URL(INVITATION_PATH, a.origin), {
          headers: { [READY_HEADER]: invitation, "X-Keepalive-Release": release },
        }),
      );
    expect((await confirm()).status).toBe(403);
    await expect(readInviterCertificate(a, invitation, lifetime.signal)).rejects.toThrow();
    expect(first.replacementReady).toBe(false);
    expect(first.pendingHandoff).toBe(true);
    await expect(checkUpload(a, crypto.randomUUID(), lifetime.signal)).rejects.toBeInstanceOf(
      InvitationUnavailable,
    );
    const short = await first.fetch(
      new Request(`${a.origin}/__keepalive/upload`, {
        method: "POST",
        body: new Uint8Array(UPLOAD_BYTES - 1),
        headers: { Origin: proxyOrigin, "X-Keepalive-Ready": invitation },
      }),
    );
    expect(short.status).toBe(422);
    expect(first.replacementReady).toBe(false);
    expect(await checkUpload(a, invitation, lifetime.signal)).toBe(true);
    expect((await confirm()).status).toBe(204);
    clock.mockReturnValue(offeredAt + ADMISSION_WINDOW_MS + 2 * INVITATION_ACK_MS + 2);
    expect((await confirm()).status).toBe(204);
    expect(await waitForWork(a, lifetime.signal)).toBeNull();
    await expect(readInviterCertificate(a, crypto.randomUUID(), lifetime.signal)).rejects.toThrow();
    await expect(readInviterCertificate(a, invitation, lifetime.signal)).resolves.toEqual({
      bundle,
      knownHosts: 1,
    });
    // older peers occupy the insertion-order slots but are departing too.
    for (const label of ["c", "d", "e"]) {
      const old = {
        ...a,
        origin: `https://p-${label.repeat(26)}.${HOST_PARENT}`,
        publisherID: `pub_${label.repeat(22)}`,
        runID: `srun_${label.repeat(22)}`,
      };
      const report = new Gossip(release, old, Date.now(), {
        departing: true,
        endsAt: Date.now() + 60_000,
      }).message(Date.now());
      expect(
        (
          await first.fetch(
            new Request(new URL(PEERS_PATH, a.origin), {
              method: "POST",
              body: JSON.stringify(report),
            }),
          )
        ).status,
      ).toBe(200);
    }
    const starting = second.start(
      b,
      Date.now(),
      a,
      invitation,
      () => {},
      () => false,
    );
    void starting.catch(() => {});
    await checking.promise;
    expect(first.pendingHandoff).toBe(true);
    expect(first.replacementReady).toBe(false);
    const beforeReady = parseMessage(
      await (await first.fetch(new Request(new URL(PEERS_PATH, a.origin)))).json(),
      release,
      Date.now(),
    );
    expect(beforeReady?.changes.some((host) => host.runID === b.runID)).toBe(false);
    checked.resolve();
    await starting;
    expect(directCheck).toHaveBeenCalledOnce();
    expect(confirmations).toBe(lost ? 2 : 1);
    expect(uploads).toBe(lost ? 2 : 1);
    expect(first.replacementReady).toBe(true);
    expect((await confirm()).status).toBe(403);
    expect(first.replacement?.runID).toBe(b.runID);
    const replay = (run: Host) =>
      first.fetch(
        new Request(new URL(PEERS_PATH, a.origin), {
          method: "POST",
          headers: { [READY_HEADER]: invitation },
          body: JSON.stringify(new Gossip(release, run, Date.now()).message(Date.now())),
        }),
      );
    expect((await replay({ ...b, runID: `srun_${"3".repeat(22)}`, runNumber: "3" })).status).toBe(
      403,
    );
    clock.mockReturnValue(Date.now() + 12_000);
    expect(first.confirmingHandoff).toBe(false);
    expect(first.pendingHandoff).toBe(false);
    expect((await replay(b)).status).toBe(403);
    await expect(readInviterCertificate(a, invitation, lifetime.signal)).rejects.toThrow();
    expect((await first.fetch(new Request(a.origin))).ok).toBe(true);
    await first.stop();
    const afterStop = parseMessage(
      await (await second.fetch(new Request(new URL(PEERS_PATH, b.origin)))).json(),
      release,
      Date.now(),
    );
    expect(
      afterStop?.changes.find((change) => change.runID === a.runID)?.left,
      "the confirmed successor must learn its donor stopped",
    ).toBe(true);
    if (afterStop === undefined) throw new Error("missing successor report");
    await first.fetch(
      new Request(new URL(PEERS_PATH, a.origin), {
        method: "POST",
        body: JSON.stringify({
          ...afterStop,
          from: { ...afterStop.from, seq: afterStop.from.seq + 1, left: true },
        }),
      }),
    );
    expect(first.replacementReady).toBe(false);
  } finally {
    checked.resolve();
    lifetime.abort();
    await Promise.all([first.stop(), second.stop()]);
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  }
}

it.each([
  1_000,
  6_000,
  8_000,
  20_000,
  STARTUP_MS + STARTUP_MARGIN_MS - 1,
  STARTUP_MS + STARTUP_MARGIN_MS,
  STARTUP_MS + 10_000,
])("bounds handoff work by a donor's %i ms remaining turn", async (remaining) => {
  const release = "a".repeat(64);
  const page = "https://keepthisalive.com";
  const lifetime = new AbortController();
  const host: Host = {
    origin: `https://p-${"a".repeat(26)}.${HOST_PARENT}`,
    publisherID: `pub_${"a".repeat(22)}`,
    runID: `srun_${"a".repeat(22)}`,
    runNumber: "1",
  };
  const donor = peerServer(release, [page], async () => new Response(), lifetime.signal);
  const now = Date.now();
  const endsAt = now + remaining;
  const clock = vi.spyOn(Date, "now").mockReturnValue(now);
  vi.stubGlobal("fetch", (url: URL, init: RequestInit) => {
    const headers = new Headers(init.headers);
    headers.set("Origin", page);
    return donor.fetch(new Request(url, { ...init, headers }));
  });
  try {
    await donor.start(
      host,
      now - ADMISSION_WINDOW_MS,
      undefined,
      undefined,
      () => {},
      () => true,
      { endsAt },
    );
    const invitation = await waitForWork(host, lifetime.signal);
    if (remaining < STARTUP_MS + STARTUP_MARGIN_MS) {
      expect(invitation).toBeNull();
      expect(donor.pendingHandoff).toBe(false);
      return;
    }
    if (!invitation) throw new Error("missing invitation");
    expect(donor.pendingHandoff).toBe(true);
    const report = () =>
      donor
        .fetch(new Request(new URL(PEERS_PATH, host.origin)))
        .then((response) => response.json());
    expect(parseMessage(await report(), release, Date.now())?.from.startingUntil).toBe(
      Math.min(now + INVITATION_ACK_MS, endsAt),
    );
    clock.mockReturnValue(now + Math.min(INVITATION_ACK_MS - 1, remaining - 2_000));
    expect(await checkUpload(host, invitation, lifetime.signal)).toBe(true);
    expect(parseMessage(await report(), release, Date.now())?.from.startingUntil).toBe(endsAt);
    clock.mockReturnValue(endsAt - 1);
    expect(await checkUpload(host, invitation, lifetime.signal)).toBe(true);
    expect(parseMessage(await report(), release, Date.now())?.from.startingUntil).toBe(endsAt);
    expect(donor.pendingHandoff).toBe(true);
    clock.mockReturnValue(endsAt);
    expect(donor.pendingHandoff).toBe(false);
    await expect(checkUpload(host, invitation, lifetime.signal)).rejects.toBeInstanceOf(
      InvitationUnavailable,
    );
    expect(await waitForWork(host, lifetime.signal)).toBeNull();
  } finally {
    lifetime.abort();
    await donor.stop();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  }
});

it("releases only the matching invitation and reoffers in the next admission window", async () => {
  const release = "a".repeat(64);
  const page = "https://keepthisalive.com";
  const lifetime = new AbortController();
  const host: Host = {
    origin: `https://p-${"a".repeat(26)}.${HOST_PARENT}`,
    publisherID: `pub_${"a".repeat(22)}`,
    runID: `srun_${"a".repeat(22)}`,
    runNumber: "1",
  };
  const donor = peerServer(release, [page], async () => new Response(), lifetime.signal);
  vi.stubGlobal("fetch", (url: URL, init: RequestInit) => {
    const headers = new Headers(init.headers);
    headers.set("Origin", page);
    return donor.fetch(new Request(url, { ...init, headers }));
  });
  try {
    const now = Math.floor(Date.now() / ADMISSION_WINDOW_MS) * ADMISSION_WINDOW_MS;
    const clock = vi.spyOn(Date, "now").mockReturnValue(now);
    await donor.start(
      host,
      now - ADMISSION_WINDOW_MS,
      undefined,
      undefined,
      () => {},
      () => false,
    );
    const invitation = await waitForWork(host, lifetime.signal);
    if (!invitation) throw new Error("No invitation.");
    const preflight = await donor.fetch(
      new Request(new URL(INVITATION_PATH, host.origin), {
        method: "OPTIONS",
        headers: {
          Origin: page,
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": `${READY_HEADER}, X-Keepalive-Release`,
        },
      }),
    );
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe(page);
    expect(preflight.headers.get("Access-Control-Allow-Headers")).toContain("X-Keepalive-Release");
    await releaseInvitation(host, crypto.randomUUID(), release);
    await releaseInvitation(host, invitation, "b".repeat(64));
    const crossOrigin = new Request(new URL(INVITATION_PATH, host.origin), {
      method: "POST",
      headers: {
        Origin: "https://other.test",
        [READY_HEADER]: invitation,
        "X-Keepalive-Release": release,
      },
    });
    expect((await donor.fetch(crossOrigin)).status).toBe(403);
    expect(await waitForWork(host, lifetime.signal)).toBeNull();
    expect(await checkUpload(host, invitation, lifetime.signal)).toBe(true);
    clock.mockReturnValue(now + INVITATION_ACK_MS + 1);
    expect(await checkUpload(host, invitation, lifetime.signal)).toBe(true);
    expect(await waitForWork(host, lifetime.signal)).toBeNull();
    await releaseInvitation(host, invitation, release);
    expect(await waitForWork(host, lifetime.signal)).toBeNull();
    clock.mockReturnValue(now + ADMISSION_WINDOW_MS + 1);
    const next = await waitForWork(host, lifetime.signal);
    expect(next).not.toBeNull();
    expect(next).not.toBe(invitation);
    await releaseInvitation(host, invitation, release);
    expect(await waitForWork(host, lifetime.signal)).toBeNull();
    if (!next) throw new Error("No replacement invitation.");
    expect(await checkUpload(host, next, lifetime.signal)).toBe(true);
    clock.mockReturnValue(Date.now() + STARTUP_MS - 1);
    expect(await checkUpload(host, next, lifetime.signal)).toBe(true);
    clock.mockReturnValue(Date.now() + 1);
    await expect(checkUpload(host, next, lifetime.signal)).rejects.toBeInstanceOf(
      InvitationUnavailable,
    );
    expect(await waitForWork(host, lifetime.signal)).not.toBeNull();
  } finally {
    lifetime.abort();
    await donor.stop();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  }
});
