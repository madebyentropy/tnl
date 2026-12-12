import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { dailyFailureBody } from "../ci/daily-failure.ts";
import { fuzzFailureReport, readFuzzFailures } from "./fuzz-report.ts";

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
    const body = dailyFailureBody(
      fuzzFailureReport,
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
