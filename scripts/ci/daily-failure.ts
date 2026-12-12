export interface DailyFailure {
  target: string;
  detail: string;
}

export interface DailyFailureReport {
  marker: string;
  title: string;
  campaign: string;
  jobPrefixes: readonly string[];
  reproduction: readonly string[];
}

export type IssueRequest = (path: string, method?: string, body?: object) => Promise<unknown>;

export async function publishDailyFailure(
  request: IssueRequest,
  repository: string,
  report: Pick<DailyFailureReport, "marker" | "title">,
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
        issue.title === report.title &&
        "body" in issue &&
        typeof issue.body === "string" &&
        issue.body.includes(report.marker) &&
        "number" in issue &&
        typeof issue.number === "number" &&
        Number.isSafeInteger(issue.number) &&
        issue.number > 0,
    );
    if (existing) {
      await request(`/repos/${repository}/issues/${existing.number}/comments`, "POST", { body });
      return;
    }
    if (issues.length < 100) break;
  }
  await request(`/repos/${repository}/issues`, "POST", {
    title: report.title,
    body: `${report.marker}\n\n${body}`,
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

export function dailyFailureBody(
  report: DailyFailureReport,
  runURL: string,
  sha: string,
  failures: DailyFailure[],
  jobs: string,
): string {
  return [
    `The scheduled ${report.campaign} failed at commit \`${sha}\`.`,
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
    ...report.reproduction,
    "",
    "A later green run does not close this issue. Confirm the failure and retain a regression test or explain the infrastructure failure before closing it.",
  ].join("\n");
}

export function dailyFailureContext(environment: Record<string, string | undefined>) {
  const repository = environment.GITHUB_REPOSITORY ?? "";
  const run = environment.GITHUB_RUN_ID ?? "";
  const attempt = environment.GITHUB_RUN_ATTEMPT ?? "";
  const sha = environment.GITHUB_SHA ?? "";
  const token = environment.GITHUB_TOKEN;
  if (
    environment.GITHUB_EVENT_NAME !== "schedule" ||
    environment.GITHUB_REF !== "refs/heads/main" ||
    !/^[\w.-]+\/[\w.-]+$/.test(repository) ||
    !/^\d+$/.test(run) ||
    !/^\d+$/.test(attempt) ||
    !/^[a-f0-9]{40}$/.test(sha) ||
    !token
  )
    throw new Error("missing or untrusted daily failure report context");
  return { repository, run, attempt, sha, token };
}

export async function reportDailyFailure(
  report: DailyFailureReport,
  readFailures: () => DailyFailure[],
): Promise<void> {
  const { repository, run, attempt, sha, token } = dailyFailureContext(process.env);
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
      throw new Error(`GitHub daily reporting failed: ${method} ${path}: ${response.status}`);
    return response.json();
  };
  let failures: DailyFailure[];
  try {
    failures = readFailures();
  } catch (error) {
    failures = [{ target: "Campaign evidence unavailable", detail: String(error) }];
  }
  const response = await request(
    `/repos/${repository}/actions/runs/${run}/attempts/${attempt}/jobs?per_page=100`,
  );
  const jobs: string[] = [];
  if (
    typeof response === "object" &&
    response !== null &&
    "jobs" in response &&
    Array.isArray(response.jobs)
  ) {
    for (const job of response.jobs) {
      if (
        typeof job === "object" &&
        job !== null &&
        "name" in job &&
        typeof job.name === "string" &&
        report.jobPrefixes.some((prefix) => job.name.startsWith(prefix)) &&
        "conclusion" in job &&
        job.conclusion !== "success"
      )
        jobs.push(
          `- ${safeText(job.name)}: **${safeText(String(job.conclusion ?? "in progress"))}**`,
        );
    }
  }
  await publishDailyFailure(
    request,
    repository,
    report,
    dailyFailureBody(
      report,
      `https://github.com/${repository}/actions/runs/${run}/attempts/${attempt}`,
      sha,
      failures,
      jobs.join("\n") || "Check the failed job steps for setup failures and timeouts.",
    ),
  );
}
