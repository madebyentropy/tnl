import { Buffer } from "node:buffer";
import { expect, test, vi } from "vitest";
import { z } from "zod";

import { run, setMetric } from "./fixture.ts";
import { publishBenchmarkHistory } from "./publication.ts";
import { appendBenchmark } from "./results.ts";
import { benchmarkHistorySchema } from "./schema.ts";

const context = {
  repository: "madebyentropy/tnl",
  token: "test-token",
  sha: "b".repeat(40),
  ref: "refs/heads/main",
  event: "push",
};
const initial = appendBenchmark({ schema_version: 2, runs: [] }, run(), true);
const encoded = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64");
const historyResponse = (sha: string, value: unknown = initial) =>
  Response.json({ sha, encoding: "base64", content: encoded(value) });

function writtenHistory(fetcher: ReturnType<typeof vi.fn<typeof fetch>>) {
  const request = fetcher.mock.calls.findLast(([, options]) => options?.method === "PUT");
  const body = z
    .object({
      branch: z.literal("bench"),
      content: z.string(),
      sha: z.string().optional(),
    })
    .parse(JSON.parse(String(request?.[1]?.body)));
  return {
    ...body,
    history: benchmarkHistorySchema.parse(
      JSON.parse(Buffer.from(body.content, "base64").toString("utf8")),
    ),
  };
}

test("creates the history branch and publishes the first complete main run", async () => {
  const fetcher = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(new Response(null, { status: 404 }))
    .mockResolvedValueOnce(Response.json({}, { status: 201 }))
    .mockResolvedValueOnce(new Response(null, { status: 404 }))
    .mockResolvedValueOnce(Response.json({}));
  await publishBenchmarkHistory(run("b"), context, fetcher);
  expect(fetcher).toHaveBeenCalledTimes(4);
  expect(fetcher.mock.calls[0]?.[0]).toBe(
    "https://api.github.com/repos/madebyentropy/tnl/git/ref/heads/bench",
  );
  expect(fetcher.mock.calls[1]?.[1]?.method).toBe("POST");
  expect(JSON.parse(String(fetcher.mock.calls[1]?.[1]?.body))).toEqual({
    ref: "refs/heads/bench",
    sha: context.sha,
  });
  expect(fetcher.mock.calls[2]?.[0]).toBe(
    "https://api.github.com/repos/madebyentropy/tnl/contents/results.json?ref=bench",
  );
  const written = writtenHistory(fetcher);
  expect(written.sha).toBeUndefined();
  expect(written.history.runs).toEqual([{ ...run("b"), passed: true }]);
});

test("keeps failed main measurements without promoting their baseline", async () => {
  const fetcher = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(historyResponse("old-content"))
    .mockResolvedValueOnce(Response.json({}));
  await publishBenchmarkHistory(run("b", 120), context, fetcher);
  expect(writtenHistory(fetcher).history.runs.map(({ passed }) => passed)).toEqual([true, false]);
  expect(writtenHistory(fetcher).sha).toBe("old-content");
});

test("a failed control is retained even when there is no baseline", async () => {
  const candidate = run("b");
  setMetric(candidate, "udp-auto.echo.65536.1.failures.tcp", 1);
  const fetcher = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(new Response(null, { status: 404 }))
    .mockResolvedValueOnce(Response.json({}));
  await publishBenchmarkHistory(candidate, context, fetcher);
  expect(writtenHistory(fetcher).history.runs).toEqual([{ ...candidate, passed: false }]);
});

test("only manual full measurements write the separate full history", async () => {
  const candidate = run("b", 100, "full");
  const fetcher = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(new Response(null, { status: 404 }))
    .mockResolvedValueOnce(Response.json({}));
  await expect(
    publishBenchmarkHistory(candidate, { ...context, event: "schedule" }, fetcher),
  ).rejects.toThrow("only manual");
  expect(fetcher).not.toHaveBeenCalled();
  await publishBenchmarkHistory(candidate, { ...context, event: "workflow_dispatch" }, fetcher);
  expect(fetcher.mock.calls[1]?.[0]).toMatch(/\/contents\/full\.json\?ref=bench$/);
  expect(fetcher.mock.calls[2]?.[0]).toMatch(/\/contents\/full\.json$/);
  expect(writtenHistory(fetcher).history.runs).toEqual([{ ...candidate, passed: true }]);
});

test("publishes scheduled main measurements through the same protected history writer", async () => {
  const fetcher = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(historyResponse("old-content"))
    .mockResolvedValueOnce(Response.json({}));
  await publishBenchmarkHistory(run("b"), { ...context, event: "schedule" }, fetcher);
  expect(writtenHistory(fetcher).history.runs.at(-1)?.commit).toBe("b".repeat(40));
});

test("reads a large history through its blob and retries a conflicting writer", async () => {
  const concurrent = appendBenchmark(initial, run("c"), true);
  const fetcher = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(Response.json({ sha: "large-blob", encoding: "none" }))
    .mockResolvedValueOnce(Response.json({ encoding: "base64", content: encoded(initial) }))
    .mockResolvedValueOnce(new Response(null, { status: 409 }))
    .mockResolvedValueOnce(historyResponse("new-content", concurrent))
    .mockResolvedValueOnce(Response.json({}));
  await publishBenchmarkHistory(run("b"), context, fetcher);
  expect(fetcher.mock.calls[2]?.[0]).toBe(
    "https://api.github.com/repos/madebyentropy/tnl/git/blobs/large-blob",
  );
  expect(writtenHistory(fetcher).sha).toBe("new-content");
  expect(writtenHistory(fetcher).history.runs.map(({ commit }) => commit)).toEqual([
    "a".repeat(40),
    "c".repeat(40),
    "b".repeat(40),
  ]);
});

test.each([
  { ref: "refs/pull/1/merge" },
  { event: "pull_request" },
  { sha: "c".repeat(40) },
  { ref: "refs/heads/other", event: "schedule" },
])("refuses untrusted or mismatched publication before making requests: %j", async (change) => {
  const fetcher = vi.fn<typeof fetch>();
  await expect(
    publishBenchmarkHistory(run("b"), { ...context, ...change }, fetcher),
  ).rejects.toThrow();
  expect(fetcher).not.toHaveBeenCalled();
});

test("never replaces history when reading it fails or validation fails", async () => {
  for (const response of [
    new Response(null, { status: 503 }),
    historyResponse("broken", { schema_version: 1, runs: [] }),
  ]) {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(response);
    await expect(publishBenchmarkHistory(run("b"), context, fetcher)).rejects.toThrow();
    expect(fetcher.mock.calls.some(([, options]) => options?.method === "PUT")).toBe(false);
  }
});
