import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { readNetworkFailures } from "./network-report.ts";

test("report only failing cases, with their actual seed and no raw logs", ({ onTestFinished }) => {
  const directory = mkdtempSync(join(tmpdir(), "tnl-network-report-"));
  onTestFinished(() => rmSync(directory, { recursive: true }));
  expect(readNetworkFailures(directory)[0]?.target).toBe("Network job failed");
  const scenario = "nightly-postgres-mixed";
  for (const [suffix, passed] of [
    ["acf123", true],
    ["456abc", false],
  ] as const) {
    const path = join(directory, `${scenario}-1-${suffix}`);
    mkdirSync(path);
    writeFileSync(
      join(path, "timings.json"),
      JSON.stringify([
        { phase: "application", passed },
        { phase: "cleanup", passed: true },
      ]),
    );
    writeFileSync(
      join(path, "trace.json"),
      JSON.stringify({ scenario, seed: passed ? "729184" : "918200015544" }),
    );
    writeFileSync(join(path, "connector.log"), "private fixture log");
  }
  const failures = readNetworkFailures(directory);
  expect(failures).toHaveLength(1);
  expect(failures[0]?.detail).toContain("Failed phases: application");
  expect(failures[0]?.detail).toContain(`SCENARIO=${scenario} SEED=918200015544`);
  expect(failures[0]?.detail).not.toContain("private fixture log");
  writeFileSync(
    join(directory, `${scenario}-1-456abc`, "trace.json"),
    JSON.stringify({ scenario, seed: "invalid" }),
  );
  expect(readNetworkFailures(directory)[0]?.detail).not.toContain("Reproduce:");
});
