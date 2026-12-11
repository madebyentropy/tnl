import type { PublisherFixture } from "../../../packages/ts/test/portable-publisher-integration/fixture.ts";

export function installPeerFixture(
  fixture: Pick<PublisherFixture, "publisher_alias_parent" | "api_token" | "api_url">,
) {
  const originalFetch = globalThis.fetch;
  const nativeFetch = originalFetch.bind(globalThis);
  const statuses: { method: string; status: number }[] = [];
  // only the browser-to-fixture hop is adapted. Go verifies visitor TLS and
  // sends every peer request through real ingress, WSS relays and publishers.
  globalThis.fetch = Object.assign(async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    if (!new URL(request.url).hostname.endsWith("." + fixture.publisher_alias_parent))
      return nativeFetch(request);
    const headers = new Headers(request.headers);
    headers.set("X-Tnl-Fixture-Token", fixture.api_token);
    headers.set("X-Tnl-Fixture-URL", request.url);
    const body = request.method === "POST" ? await request.arrayBuffer() : undefined;
    request.signal.throwIfAborted();
    const response = await nativeFetch(fixture.api_url + "/peer", {
      method: request.method,
      headers,
      ...(body === undefined ? {} : { body }),
      signal: request.signal,
      // targets share this fixture URL; retain the caller's cache policy so
      // stalled requests do not serialize otherwise independent peer reads.
      cache: request.cache,
      credentials: "omit",
      redirect: "error",
    });
    if (statuses.length === 32) statuses.shift();
    statuses.push({ method: request.method, status: response.status });
    return response;
  }, originalFetch);
  return {
    statuses,
    restore: () => {
      globalThis.fetch = originalFetch;
    },
  };
}
