import type { BrowserContext } from "playwright";

export class SmokeError extends Error {
  readonly code:
    | "smoke.invalid_limits"
    | "smoke.deadline"
    | "smoke.byte_limit"
    | "smoke.response_limit"
    | "smoke.issuance_blocked"
    | "smoke.origin_blocked"
    | "smoke.redirect_blocked"
    | "smoke.operation_failed";

  constructor(code: SmokeError["code"], cause?: unknown) {
    super(
      {
        "smoke.invalid_limits": "Invalid smoke limits.",
        "smoke.deadline": "The smoke deadline expired.",
        "smoke.byte_limit": "The smoke exhausted its decoded HTTP byte budget.",
        "smoke.response_limit": "A response exceeded its reserved decoded size.",
        "smoke.issuance_blocked": "Managed certificate issuance is blocked for this check.",
        "smoke.origin_blocked": "A request left the approved smoke origins.",
        "smoke.redirect_blocked": "A smoke response tried to redirect.",
        "smoke.operation_failed": "The production restart check failed.",
      }[code],
      { cause },
    );
    this.code = code;
  }
}

type NetworkOptions = {
  bytes: number;
  milliseconds: number;
  allow: (url: URL) => boolean;
  responseLimit: (url: URL) => number;
  observe?: (url: URL, method: string, status: number, body: Uint8Array) => void;
  get?: typeof fetch;
};

// reserve complete responses before starting work, including concurrent page,
// dedicated-worker and independent probe requests. failed reservations are not
// retried. this instrumented HTTP/1 fetch hop is not a native Chrome HTTP/2 test.
class GuardedNetwork {
  readonly lifetime = new AbortController();
  private readonly timer: ReturnType<typeof setTimeout>;
  private reserved = 0;
  private received = 0;
  private sent = 0;
  private requests = 0;
  private blockedIssuances = 0;
  private readonly options: NetworkOptions;
  private readonly pending = new Set<Promise<Response>>();

  constructor(options: NetworkOptions, maximum: { bytes: number; milliseconds: number }) {
    this.options = options;
    if (
      !Number.isSafeInteger(options.bytes) ||
      options.bytes < 1 ||
      options.bytes > maximum.bytes ||
      !Number.isSafeInteger(options.milliseconds) ||
      options.milliseconds < 1 ||
      options.milliseconds > maximum.milliseconds
    )
      throw new SmokeError("smoke.invalid_limits");
    this.timer = setTimeout(
      () => this.stop(new SmokeError("smoke.deadline")),
      options.milliseconds,
    );
  }

  stop(cause: unknown) {
    if (!this.lifetime.signal.aborted) this.lifetime.abort(cause);
  }

  snapshot() {
    return {
      decodedReceivedBytes: this.received,
      decodedSentBytes: this.sent,
      reservedBytes: this.reserved,
      requests: this.requests,
      blockedIssuances: this.blockedIssuances,
      byteLimit: this.options.bytes,
    };
  }

  readonly fetch: typeof fetch = (input, init) => {
    const work = this.perform(input, init);
    this.pending.add(work);
    void work.finally(() => this.pending.delete(work)).catch(() => {});
    return work;
  };

  private readonly perform: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const { signal } = this.lifetime;
    signal.throwIfAborted();
    const fail = (code: SmokeError["code"]): never => {
      const error = new SmokeError(code);
      this.stop(error);
      throw error;
    };
    if (url.pathname.includes("/certificate-issuances")) {
      this.blockedIssuances++;
      fail("smoke.issuance_blocked");
    }
    if (!this.options.allow(url) || url.username || url.password) fail("smoke.origin_blocked");
    const limit = this.options.responseLimit(url);
    if (!Number.isSafeInteger(limit) || limit < 0 || limit > 32 * 1024 * 1024)
      fail("smoke.invalid_limits");
    const body = request.body ? new Uint8Array(await request.arrayBuffer()) : undefined;
    // one extra byte detects an oversized response without an unbounded read.
    const reservation = limit + 1 + (body?.length ?? 0);
    if (this.received + this.sent + this.reserved + reservation > this.options.bytes)
      fail("smoke.byte_limit");
    this.reserved += reservation;
    this.requests++;
    let received = 0;
    try {
      this.sent += body?.length ?? 0;
      const headers = new Headers(request.headers);
      headers.set("accept-encoding", "gzip");
      const response = await (this.options.get ?? fetch)(request.url, {
        method: request.method,
        headers,
        ...(body === undefined ? {} : { body }),
        redirect: "manual",
        signal: AbortSignal.any([signal, request.signal, AbortSignal.timeout(30_000)]),
      });
      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel();
        fail("smoke.redirect_blocked");
      }
      const chunks: Uint8Array[] = [];
      if (response.body) {
        const reader = response.body.getReader({ mode: "byob" });
        try {
          for (;;) {
            const { done, value } = await reader.read(
              new Uint8Array(Math.min(16_384, limit + 1 - received)),
            );
            if (value) {
              received += value.length;
              this.received += value.length;
              if (received > limit) fail("smoke.response_limit");
              chunks.push(value);
            }
            if (done) break;
          }
        } finally {
          await reader.cancel();
          reader.releaseLock();
        }
      }
      const bytes = new Uint8Array(received);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.length;
      }
      this.options.observe?.(url, request.method, response.status, bytes);
      const decodedHeaders = new Headers(response.headers);
      decodedHeaders.delete("content-encoding");
      decodedHeaders.delete("transfer-encoding");
      decodedHeaders.set("content-length", String(bytes.length));
      return new Response(
        [101, 204, 205, 304].includes(response.status) || request.method === "HEAD" ? null : bytes,
        { status: response.status, statusText: response.statusText, headers: decodedHeaders },
      );
    } finally {
      this.reserved -= reservation;
    }
  };

  async attach(context: BrowserContext) {
    await context.route("**/*", async (route) => {
      const request = route.request();
      const body = request.postDataBuffer();
      try {
        const response = await this.fetch(request.url(), {
          method: request.method(),
          headers: await request.allHeaders(),
          ...(body === null ? {} : { body: new Uint8Array(body) }),
        });
        await route.fulfill({
          status: response.status,
          headers: Object.fromEntries(response.headers),
          body: Buffer.from(await response.arrayBuffer()),
        });
      } catch {
        await route.abort("blockedbyclient").catch(() => {});
      }
    });
  }

  close() {
    clearTimeout(this.timer);
    this.stop(new DOMException("Smoke network closed.", "AbortError"));
  }

  async join() {
    await Promise.allSettled(this.pending);
  }
}

export class BoundedNetwork extends GuardedNetwork {
  constructor(options: NetworkOptions) {
    super(options, { bytes: 128 * 1024 * 1024, milliseconds: 600_000 });
  }
}

// the publisher campaign has a separate aggregate budget. callers must still
// pin the release, account for owned identities, and verify teardown. this does
// not raise the restart smoke's limits or count multiplexed WSS wire overhead.
export class PublisherLoadNetwork extends GuardedNetwork {
  constructor(options: NetworkOptions) {
    super(options, { bytes: 16 * 1024 ** 3, milliseconds: 20 * 60_000 });
  }
}
