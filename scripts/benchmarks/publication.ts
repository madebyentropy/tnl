import { Buffer } from "node:buffer";
import { z } from "zod";

import { appendBenchmark, compareBenchmarks } from "./results.ts";
import { benchmarkHistorySchema, benchmarkRunSchema, type BenchmarkHistory } from "./schema.ts";

export async function publishBenchmarkHistory(
  input: unknown,
  context: {
    repository: string | undefined;
    token: string | undefined;
    sha: string | undefined;
    ref: string | undefined;
    event: string | undefined;
  },
  fetcher: typeof fetch = fetch,
): Promise<void> {
  const branch = "0xcadams/benchmark-results";
  const repository = z
    .string()
    .regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/)
    .parse(context.repository);
  const token = z.string().min(1).parse(context.token);
  const sha = z
    .string()
    .regex(/^[a-f0-9]{40}$/)
    .parse(context.sha);
  if (
    context.ref !== "refs/heads/main" ||
    !["push", "workflow_dispatch"].includes(context.event ?? "")
  ) {
    throw new Error("only main benchmark runs may publish history");
  }
  const run = benchmarkRunSchema.parse(input);
  if (run.commit !== sha) throw new Error("benchmark result does not match this main commit");

  async function request(path: string, method = "GET", body?: unknown): Promise<Response> {
    return fetcher(`https://api.github.com/repos/${repository}/${path}`, {
      method,
      redirect: "error",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(20_000),
    });
  }

  const reference = await request(`git/ref/heads/${branch}`);
  if (reference.status === 404) {
    const created = await request("git/refs", "POST", { ref: `refs/heads/${branch}`, sha });
    if (!created.ok && created.status !== 422) {
      throw new Error(`create benchmark data branch: HTTP ${created.status}`);
    }
  } else if (!reference.ok) {
    throw new Error(`read benchmark data branch: HTTP ${reference.status}`);
  }

  for (let attempt = 0; attempt < 3; attempt++) {
    let previousSHA: string | undefined;
    let history: BenchmarkHistory = { schema_version: 1, runs: [] };
    const previous = await request(`contents/results.json?ref=${encodeURIComponent(branch)}`);
    if (previous.status !== 404) {
      if (!previous.ok) throw new Error(`read benchmark history: HTTP ${previous.status}`);
      const file = z
        .object({
          sha: z.string(),
          content: z.string().optional(),
          encoding: z.string().optional(),
        })
        .parse(await previous.json());
      previousSHA = file.sha;
      let content = file.content;
      if (file.encoding !== "base64") {
        const blobResponse = await request(`git/blobs/${file.sha}`);
        if (!blobResponse.ok)
          throw new Error(`read benchmark history blob: HTTP ${blobResponse.status}`);
        content = z
          .object({ content: z.string(), encoding: z.literal("base64") })
          .parse(await blobResponse.json()).content;
      }
      if (content === undefined) throw new Error("benchmark history has no content");
      history = benchmarkHistorySchema.parse(
        JSON.parse(Buffer.from(content, "base64").toString("utf8")),
      );
    }
    const comparison = compareBenchmarks(run, history);
    const updated = appendBenchmark(history, run, comparison.regressions.length === 0);
    const result = await request("contents/results.json", "PUT", {
      branch,
      message: `chore: record benchmarks for ${sha.slice(0, 7)}`,
      content: Buffer.from(`${JSON.stringify(updated)}\n`).toString("base64"),
      ...(previousSHA ? { sha: previousSHA } : {}),
    });
    if (result.ok) {
      return;
    }
    if (attempt === 2 || result.status !== 409) {
      throw new Error(`publish benchmark history: HTTP ${result.status}`);
    }
  }
}
