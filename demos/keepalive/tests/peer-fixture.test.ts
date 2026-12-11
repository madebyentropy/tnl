import { afterEach, expect, it, vi } from "vitest";
import { installPeerFixture } from "./peer-fixture.ts";

afterEach(() => vi.unstubAllGlobals());

it("preserves no-store when distinct peers share the browser-to-fixture hop", async () => {
  const requests: Request[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof fetch>(async (input, init) => {
      requests.push(new Request(input, init));
      return new Response("fixture");
    }),
  );
  const hop = installPeerFixture({
    publisher_alias_parent: "fixture.test",
    api_url: "https://localhost:1234",
    api_token: "fixture-token",
  });
  try {
    await Promise.all(
      ["a", "b"].map((name) =>
        fetch(`https://p-${name}.fixture.test/app.js`, { cache: "no-store" }),
      ),
    );
    expect(requests).toHaveLength(2);
    expect(requests.map((request) => request.url)).toEqual([
      "https://localhost:1234/peer",
      "https://localhost:1234/peer",
    ]);
    expect(requests.map((request) => request.headers.get("X-Tnl-Fixture-URL"))).toEqual([
      "https://p-a.fixture.test/app.js",
      "https://p-b.fixture.test/app.js",
    ]);
    expect(requests.every((request) => request.cache === "no-store")).toBe(true);
  } finally {
    hop.restore();
  }
});
