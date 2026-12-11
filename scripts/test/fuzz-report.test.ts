import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { fuzzFailureBody, publishFuzzFailure, readFuzzFailures } from "./fuzz-report.ts";

test("creates an assigned issue once and comments on subsequent failures", async () => {
  const calls: Array<{ path: string; method: string | undefined; body: object | undefined }> = [];
  let issue: object | undefined;
  const request = async (path: string, method?: string, body?: object): Promise<unknown> => {
    calls.push({ path, method, body });
    if (method !== "POST") return issue ? [issue] : [];
    if (path.endsWith("/issues")) issue = { ...body, number: 42 };
    return {};
  };
  await publishFuzzFailure(request, "owner/repo", "first failure");
  expect(calls[1]?.body).toMatchObject({ assignees: ["0xcadams"], title: "Daily fuzzing failed" });
  await publishFuzzFailure(request, "owner/repo", "repeat failure");
  expect(calls[3]).toEqual({
    path: "/repos/owner/repo/issues/42/comments",
    method: "POST",
    body: { body: "repeat failure" },
  });
});

test("reporting errors stay failures", async () => {
  await expect(
    publishFuzzFailure(
      async () => {
        throw new Error("403");
      },
      "owner/repo",
      "failure",
    ),
  ).rejects.toThrow("403");
});

test("reports target, discovery, incomplete, and missing-evidence failures", () => {
  const directory = mkdtempSync(join(tmpdir(), "tnl-fuzz-report-"));
  try {
    const summaries = [
      {
        status: "failed",
        results: [
          {
            package: "github.com/madebyentropy/tnl/internal/relay",
            name: "FuzzSTUN",
            status: "failed",
          },
        ],
      },
      { status: "failed", results: [], error: "Go fuzz discovery failed: compilation error" },
      { status: "running", results: [] },
    ];
    summaries.forEach((summary, i) => {
      const shard = join(directory, `shard-${i}`);
      mkdirSync(shard);
      writeFileSync(
        join(shard, "summary.json"),
        JSON.stringify({ schema: 1, shard: `${i + 1}/4`, ...summary }),
      );
    });
    const failures = readFuzzFailures(directory);
    expect(failures.map((failure) => failure.target).join("\n")).toMatch(
      /FuzzSTUN.*\n.*discovery.*\n.*incomplete.*\nMissing shard/s,
    );
    const body = fuzzFailureBody(
      "https://github.com/owner/repo/actions/runs/1",
      "abc",
      [...failures, { target: "bad ``` @everyone", detail: "``` <script> @someone" }],
      "Go fuzz: timed_out",
    );
    expect(body).toContain("timed_out");
    expect(body).toContain("30 days");
    expect(body).not.toContain("@everyone");
    expect(body).not.toContain("<script>");
    writeFileSync(
      join(directory, "shard-0", "summary.json"),
      JSON.stringify({
        schema: 1,
        status: "failed",
        shard: "1/4",
        results: [{ package: "../bad", name: "FuzzBad", status: "failed" }],
      }),
    );
    expect(() => readFuzzFailures(directory)).toThrow("invalid fuzz target result");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
