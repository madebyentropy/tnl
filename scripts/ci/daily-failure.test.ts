import { afterEach, expect, test, vi } from "vitest";
import {
  dailyFailureBody,
  dailyFailureContext,
  publishDailyFailure,
  reportDailyFailure,
} from "./daily-failure.ts";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const report = {
  marker: "<!-- daily-test:v1 -->",
  title: "Daily test failed",
  campaign: "test campaign",
  jobPrefixes: ["Test"],
  reproduction: ["Run the test again."],
};

test("creates an assigned issue once and comments on subsequent failures", async () => {
  const calls: Array<{ path: string; method: string | undefined; body: object | undefined }> = [];
  let issue: object | undefined;
  const request = async (path: string, method?: string, body?: object): Promise<unknown> => {
    calls.push({ path, method, body });
    if (method !== "POST") return issue ? [issue] : [];
    if (path.endsWith("/issues")) issue = { ...body, number: 42 };
    return {};
  };
  await publishDailyFailure(request, "owner/repo", report, "first failure");
  expect(calls[1]?.body).toMatchObject({
    assignees: ["0xcadams"],
    title: report.title,
    body: `${report.marker}\n\nfirst failure`,
  });
  await publishDailyFailure(request, "owner/repo", report, "repeat failure");
  expect(calls[3]).toEqual({
    path: "/repos/owner/repo/issues/42/comments",
    method: "POST",
    body: { body: "repeat failure" },
  });
});

test("reporting errors stay failures", async () => {
  await expect(
    publishDailyFailure(
      async () => {
        throw new Error("403");
      },
      "owner/repo",
      report,
      "failure",
    ),
  ).rejects.toThrow("403");
});

test("finds an existing issue beyond the first page without matching unrelated issues", async () => {
  const requests: string[] = [];
  await publishDailyFailure(
    async (path) => {
      requests.push(path);
      if (path.endsWith("&page=1"))
        return Array.from({ length: 100 }, () => ({
          title: report.title,
          body: "no marker",
          number: 1,
        }));
      if (path.endsWith("&page=2"))
        return [{ title: report.title, body: report.marker, number: 2 }];
      return {};
    },
    "owner/repo",
    report,
    "failure",
  );
  expect(requests).toHaveLength(3);
  expect(requests[2]).toBe("/repos/owner/repo/issues/2/comments");
});

test("only scheduled main runs have a reporting context", () => {
  const context = {
    GITHUB_REPOSITORY: "owner/repo",
    GITHUB_RUN_ID: "1",
    GITHUB_RUN_ATTEMPT: "2",
    GITHUB_SHA: "a".repeat(40),
    GITHUB_TOKEN: "test-token",
    GITHUB_REF: "refs/heads/main",
    GITHUB_EVENT_NAME: "schedule",
  };
  expect(dailyFailureContext(context).attempt).toBe("2");
  for (const change of [
    { GITHUB_EVENT_NAME: "pull_request" },
    { GITHUB_EVENT_NAME: "workflow_dispatch" },
    { GITHUB_REF: "refs/heads/bench" },
    { GITHUB_SHA: "invalid" },
    { GITHUB_TOKEN: "" },
  ])
    expect(() => dailyFailureContext({ ...context, ...change })).toThrow("report context");
});

test("bounds and escapes failure details while retaining reproduction instructions", () => {
  const body = dailyFailureBody(
    report,
    "https://github.com/owner/repo/actions/runs/1",
    "a".repeat(40),
    Array.from({ length: 20 }, () => ({
      target: "bad ``` @everyone",
      detail: "<script>" + "x".repeat(10000),
    })),
    "setup: timed_out",
  );
  expect(body).not.toContain("@everyone");
  expect(body).not.toContain("<script>");
  expect(body).toContain("8 additional failures");
  expect(body).toContain("setup: timed_out");
  expect(body).toContain("Run the test again.");
  expect(body).toContain("does not close this issue");
  expect(body.length).toBeLessThan(32_000);
});

test("missing artifacts still open an issue with this attempt's failed setup job", async () => {
  for (const [name, value] of Object.entries({
    GITHUB_EVENT_NAME: "schedule",
    GITHUB_REF: "refs/heads/main",
    GITHUB_REPOSITORY: "owner/repo",
    GITHUB_RUN_ID: "12",
    GITHUB_RUN_ATTEMPT: "2",
    GITHUB_SHA: "a".repeat(40),
    GITHUB_TOKEN: "test-token",
  }))
    vi.stubEnv(name, value);
  const fetcher = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({ jobs: [{ name: "Test setup", conclusion: "failure" }] }))
    .mockResolvedValueOnce(Response.json([]))
    .mockResolvedValueOnce(Response.json({ number: 1 }));
  vi.stubGlobal("fetch", fetcher);
  await reportDailyFailure(report, () => {
    throw new Error("no artifacts downloaded");
  });
  expect(fetcher.mock.calls[0]?.[0]).toBe(
    "https://api.github.com/repos/owner/repo/actions/runs/12/attempts/2/jobs?per_page=100",
  );
  const issue = String(fetcher.mock.calls[2]?.[1]?.body);
  expect(issue).toContain("Test setup");
  expect(issue).toContain("Campaign evidence unavailable");
  expect(issue).toContain("no artifacts downloaded");
  expect(issue).not.toContain("test-token");
});
