import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const marker = "<!-- tnl-daily-fuzz-failure:v1 -->";
const title = "Daily fuzzing failed";

interface Failure {
  target: string;
  detail: string;
}

export function readFuzzFailures(directory: string): Failure[] {
  const failures: Failure[] = [];
  let reports = 0;
  function visit(path: string): void {
    for (const entry of readdirSync(path, { withFileTypes: true })) {
      const file = join(path, entry.name);
      if (entry.isDirectory()) visit(file);
      else if (entry.isFile() && entry.name === "summary.json") {
        reports++;
        if (statSync(file).size > 1 << 20) throw new Error("fuzz summary exceeds its size bound");
        const summary: unknown = JSON.parse(readFileSync(file, "utf8"));
        if (
          typeof summary !== "object" ||
          summary === null ||
          !("schema" in summary) ||
          summary.schema !== 1 ||
          !("status" in summary) ||
          !["running", "failed", "passed"].includes(String(summary.status)) ||
          !("results" in summary) ||
          !Array.isArray(summary.results) ||
          summary.results.length > 1000 ||
          !("shard" in summary) ||
          typeof summary.shard !== "string" ||
          !/^\d+\/\d+$/.test(summary.shard)
        )
          throw new Error("invalid fuzz summary");
        if ("error" in summary && typeof summary.error === "string") {
          failures.push({
            target: `Shard ${summary.shard}: discovery or runner failure`,
            detail: summary.error,
          });
        }
        if (summary.status === "running") {
          let target = "";
          if (
            "active" in summary &&
            typeof summary.active === "object" &&
            summary.active !== null &&
            "name" in summary.active &&
            typeof summary.active.name === "string"
          ) {
            target = ` Last active target: ${summary.active.name}.`;
          }
          failures.push({
            target: `Shard ${summary.shard}: incomplete campaign`,
            detail: `The runner stopped before publishing its final result.${target} Check the job for a timeout or cancellation.`,
          });
        }
        for (const result of summary.results) {
          if (
            typeof result !== "object" ||
            result === null ||
            !("package" in result) ||
            typeof result.package !== "string" ||
            !/^github\.com\/madebyentropy\/tnl(?:\/[\w./-]+)?$/.test(result.package) ||
            !("name" in result) ||
            typeof result.name !== "string" ||
            !/^Fuzz[A-Za-z0-9_]+$/.test(result.name) ||
            !("status" in result) ||
            !["passed", "failed"].includes(String(result.status))
          )
            throw new Error("invalid fuzz target result");
          if (result.status === "failed")
            failures.push({
              target: `${result.package} ${result.name}`,
              detail:
                "error" in result && typeof result.error === "string"
                  ? result.error
                  : "See this target's log and any minimized input in the run artifacts.",
            });
        }
      }
    }
  }
  visit(directory);
  if (reports < 4)
    failures.push({
      target: "Missing shard evidence",
      detail: `Found ${reports} of 4 expected reports. A setup, compilation, upload, or infrastructure failure may have prevented reporting. Check the failed job steps.`,
    });
  return failures;
}

export type IssueRequest = (path: string, method?: string, body?: object) => Promise<unknown>;

export async function publishFuzzFailure(
  request: IssueRequest,
  repository: string,
  body: string,
): Promise<void> {
  // list rather than search: newly created issues must be visible immediately.
  for (let page = 1; ; page++) {
    const issues = await request(
      `/repos/${repository}/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100&page=${page}`,
    );
    if (!Array.isArray(issues)) throw new Error("invalid issue response");
    const existing = issues.find(
      (issue: unknown): issue is { number: number } =>
        typeof issue === "object" &&
        issue !== null &&
        "title" in issue &&
        issue.title === title &&
        "body" in issue &&
        typeof issue.body === "string" &&
        issue.body.includes(marker) &&
        "number" in issue &&
        Number.isSafeInteger(issue.number),
    );
    if (existing) {
      await request(`/repos/${repository}/issues/${existing.number}/comments`, "POST", { body });
      return;
    }
    if (issues.length < 100) break;
  }
  await request(`/repos/${repository}/issues`, "POST", {
    title,
    body: `${marker}\n\n${body}`,
    assignees: ["0xcadams"],
  });
}

function safeText(value: string): string {
  return value
    .slice(0, 2000)
    .replaceAll("`", "'")
    .replaceAll("@", "@\u200b")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .slice(0, 2000);
}

export function fuzzFailureBody(
  runURL: string,
  sha: string,
  failures: Failure[],
  jobs: string,
): string {
  return [
    `The scheduled fuzz campaign failed at commit \`${sha}\`.`,
    "",
    `[Open the run and its artifacts](${runURL}). Artifacts are retained for 30 days.`,
    "",
    jobs.slice(0, 4000),
    "",
    ...failures
      .slice(0, 12)
      .map(
        (failure) =>
          `### ${safeText(failure.target).slice(0, 512)}\n\n\`\`\`text\n${safeText(failure.detail)}\n\`\`\``,
      ),
    ...(failures.length > 12
      ? [`${failures.length - 12} additional failures are recorded in the run artifacts.`]
      : []),
    "",
    "Target logs and any minimized inputs are in the `fuzz-<attempt>-<shard>` artifacts. Reproduce a target with:",
    "",
    "```sh",
    "mise exec -- task go:test:fuzz PACKAGES=./path/to/package FUZZ='^FuzzTarget$' TIME=10m",
    "```",
    "",
    "For a saved input, copy it to the package's `testdata/fuzz/<target>/` directory and run its seed with `task go:test:focused PACKAGES=./path/to/package RUN='^FuzzTarget/<input-hash>$'`.",
    "",
    "A later green run does not close this issue: confirm the failure and retain a regression seed or explain the infrastructure failure before closing it.",
  ].join("\n");
}

async function main(): Promise<void> {
  const repository = process.env.GITHUB_REPOSITORY ?? "";
  const run = process.env.GITHUB_RUN_ID ?? "";
  const attempt = process.env.GITHUB_RUN_ATTEMPT ?? "";
  const sha = process.env.GITHUB_SHA ?? "";
  const token = process.env.GITHUB_TOKEN;
  if (
    !/^[\w.-]+\/[\w.-]+$/.test(repository) ||
    !/^\d+$/.test(run) ||
    !/^\d+$/.test(attempt) ||
    !/^[a-f0-9]{40}$/.test(sha) ||
    !token
  )
    throw new Error("missing GitHub fuzz report context");
  const request: IssueRequest = async (path, method = "GET", body) => {
    const response = await fetch(`https://api.github.com${path}`, {
      method,
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    if (!response.ok)
      throw new Error(`GitHub fuzz reporting failed: ${method} ${path}: ${response.status}`);
    return response.json();
  };
  let failures: Failure[];
  try {
    failures = readFuzzFailures(process.argv[2] ?? "");
  } catch (error) {
    failures = [{ target: "Campaign evidence unavailable", detail: String(error) }];
  }
  const response = await request(
    `/repos/${repository}/actions/runs/${run}/attempts/${attempt}/jobs?per_page=100`,
  );
  let jobs = "Check the failed job steps for setup failures and timeouts.";
  if (
    typeof response === "object" &&
    response !== null &&
    "jobs" in response &&
    Array.isArray(response.jobs)
  ) {
    jobs =
      response.jobs
        .filter(
          (job: unknown) =>
            typeof job === "object" &&
            job !== null &&
            "name" in job &&
            typeof job.name === "string" &&
            job.name.startsWith("Go fuzz") &&
            "conclusion" in job &&
            job.conclusion !== "success",
        )
        .map(
          (job) =>
            `- ${safeText(String(job.name))}: **${safeText(String(job.conclusion ?? "in progress"))}**`,
        )
        .join("\n") || jobs;
  }
  await publishFuzzFailure(
    request,
    repository,
    fuzzFailureBody(
      `https://github.com/${repository}/actions/runs/${run}/attempts/${attempt}`,
      sha,
      failures,
      jobs,
    ),
  );
}

if (import.meta.main) await main();
