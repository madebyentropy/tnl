import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, watch, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { describe, expect, test, vi } from "vitest";
import {
  fuzzDuration,
  parseFuzzListing,
  parseFuzzPackages,
  selectFuzzTargets,
  watchGoDeadline,
} from "./go-fuzz.ts";

const pkg = "github.com/madebyentropy/tnl/internal/example";
const targets = [
  "FuzzA",
  "FuzzB",
  "FuzzC",
  "FuzzExternal",
  "FuzzFuture",
  ...Array.from({ length: 32 }, (_, i) => `FuzzExtra${i}`),
].map((name) => ({
  package: pkg,
  directory: "/example",
  name,
}));

describe("Go fuzz runner", () => {
  test("a cold build does not consume fuzz time and progress cannot extend the target", () => {
    vi.useFakeTimers();
    try {
      const stdout = new PassThrough();
      const expired = vi.fn();
      const stop = watchGoDeadline(stdout, 195_000, expired);
      vi.advanceTimersByTime(500_000);
      stdout.write("=== RUN   FuzzA\n");
      vi.advanceTimersByTime(194_999);
      stdout.write("fuzz: elapsed: 194s\n");
      expect(expired).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(expired).toHaveBeenCalledExactlyOnceWith("Go fuzz target exceeded 195s");
      stop();
    } finally {
      vi.useRealTimers();
    }
  });

  test("a stalled build expires once even if output arrives during cleanup", () => {
    vi.useFakeTimers();
    try {
      const stdout = new PassThrough();
      const expired = vi.fn();
      const stop = watchGoDeadline(stdout, 195_000, expired);
      vi.advanceTimersByTime(600_000);
      stdout.write("late output\n");
      vi.advanceTimersByTime(195_000);
      expect(expired).toHaveBeenCalledExactlyOnceWith("Go fuzz build exceeded 600s");
      stop();
    } finally {
      vi.useRealTimers();
    }
  });

  test("includes future targets and shards each target exactly once", () => {
    for (const count of [1, 2, 4]) {
      const shards = Array.from({ length: count }, (_, index) =>
        selectFuzzTargets(targets, "^Fuzz", `${index + 1}/${count}`),
      );
      expect(
        shards
          .flat()
          .map((target) => target.name)
          .sort(),
      ).toEqual(targets.map((target) => target.name).sort());
      expect(selectFuzzTargets([...targets].reverse(), "^Fuzz", `1/${count}`)).toEqual(shards[0]);
    }
    expect(selectFuzzTargets(targets, "^FuzzFuture$", "1/1")).toEqual([targets[4]]);
  });

  test("rejects empty selections, invalid shards, duplicates, and durations", () => {
    for (const shard of ["0/1", "2/1", "1/0", "01/2", "1/65", "1"]) {
      expect(() => selectFuzzTargets(targets, "^Fuzz", shard)).toThrow();
    }
    expect(() => selectFuzzTargets(targets, "Never", "1/1")).toThrow();
    expect(() => selectFuzzTargets([], "^Fuzz", "1/1")).toThrow();
    const first = targets[0];
    if (!first) throw new Error("missing fixture");
    expect(() => selectFuzzTargets([...targets, first], "^Fuzz", "1/1")).toThrow();
    for (const time of ["", "0s", "-1s", "31m", "Infinity", "1s;exit", "1h"]) {
      expect(() => fuzzDuration(time)).toThrow();
    }
    expect(fuzzDuration("15s")).toBe(15);
    expect(fuzzDuration("10m")).toBe(600);
  });

  test("adding a target preserves existing shards and their corpus caches", () => {
    const future = { package: pkg, directory: "/example", name: "FuzzAddedLater" };
    for (let index = 1; index <= 4; index++) {
      expect(
        selectFuzzTargets([...targets, future], "^Fuzz", `${index}/4`).filter(
          (target) => target.name !== future.name,
        ),
      ).toEqual(selectFuzzTargets(targets, "^Fuzz", `${index}/4`));
    }
  });

  test("validates inventories and reads Go's authoritative test listing", () => {
    const packages = parseFuzzPackages(
      JSON.stringify({ path: pkg, directory: "/example", files: "a_test.go|external_test.go" }),
    );
    const listing = [
      { Package: pkg, Output: "FuzzA\n" },
      { Package: pkg, Output: "FuzzExternal\n" },
      { Package: pkg, Output: "ok example\n" },
      { Package: "unlisted", Output: "FuzzFake\n" },
      { Action: "pass", Package: pkg },
    ];
    expect(
      parseFuzzListing(listing.map((event) => JSON.stringify(event)).join("\n"), packages),
    ).toEqual([targets[0], targets[3]]);
    for (const value of [
      null,
      {},
      { path: "-evil", directory: "/", files: "" },
      { path: pkg, directory: "/", files: "../a_test.go" },
    ]) {
      expect(() => parseFuzzPackages(JSON.stringify(value))).toThrow();
    }
  });

  test.each(["pass", "failure", "discovery"])(
    "runs exact targets and reports %s without hiding failures",
    (mode) => {
      const directory = mkdtempSync(join(tmpdir(), "tnl-fuzz-runner-"));
      try {
        writeFileSync(
          join(directory, "a_test.go"),
          "package example\nfunc FuzzA() {}\nfunc FuzzB() {}\n",
        );
        writeFileSync(
          join(directory, "external_test.go"),
          "package example_test\nfunc FuzzExternal() {}\n",
        );
        writeFileSync(join(directory, "plain_test.go"), "package plain\nfunc TestPlain() {}\n");
        writeFileSync(
          join(directory, "go"),
          `#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
if [ "$1" = list ]; then printf '%s\\n' "$INVENTORY"; exit 0; fi
case "$*" in
  *-list=*) if [ "$MODE" = discovery ]; then echo broken; exit 2; fi; printf '%s\\n' "$LISTING"; exit 0 ;;
  *FuzzA*) if [ "$MODE" = failure ]; then echo 'failing generated input'; exit 1; fi ;;
esac
exit 0
`,
          { mode: 0o755 },
        );
        const result = spawnSync(
          process.execPath,
          [
            fileURLToPath(new URL("go-fuzz.ts", import.meta.url)),
            "--tnl-fuzz-time=1s",
            `--tnl-fuzz-report=${join(directory, "report")}`,
          ],
          {
            cwd: directory,
            encoding: "utf8",
            env: {
              ...process.env,
              PATH: `${directory}:${process.env.PATH}`,
              MODE: mode,
              CALLS: join(directory, "calls"),
              INVENTORY: [
                { path: pkg, directory, files: "a_test.go|" },
                { path: `${pkg}/external`, directory, files: "|external_test.go" },
                { path: `${pkg}/plain`, directory, files: "plain_test.go|" },
              ]
                .map((item) => JSON.stringify(item))
                .join("\n"),
              LISTING: ["FuzzA", "FuzzB", "FuzzExternal"]
                .map((name) =>
                  JSON.stringify({
                    Package: name === "FuzzExternal" ? `${pkg}/external` : pkg,
                    Output: `${name}\n`,
                  }),
                )
                .join("\n"),
            },
          },
        );
        expect(result.status, result.stderr).toBe(mode === "pass" ? 0 : 1);
        const summary = JSON.parse(readFileSync(join(directory, "report", "summary.json"), "utf8"));
        expect(summary.status).toBe(mode === "pass" ? "passed" : "failed");
        expect(summary.results).toHaveLength(mode === "discovery" ? 0 : 3);
        const commands = readFileSync(join(directory, "calls"), "utf8");
        expect(commands).toContain(`-list=^Fuzz -run=^$ ${pkg} ${pkg}/external`);
        expect(commands).not.toContain(`${pkg}/plain`);
        if (mode !== "discovery") {
          for (const name of ["FuzzA", "FuzzB", "FuzzExternal"]) {
            expect(commands).toContain(`-v -run=^$ -fuzz=^${name}$ -fuzztime=1s`);
          }
        } else {
          expect(summary.error).toContain("discovery failed");
        }
      } finally {
        rmSync(directory, { recursive: true, force: true });
      }
    },
  );

  test.each([false, true])("cancellation report (EPERM: %s)", async (denied) => {
    const directory = mkdtempSync(join(tmpdir(), "tnl-fuzz-cancel-"));
    writeFileSync(join(directory, "a_test.go"), "package example\nfunc FuzzA() {}\n");
    const preload = join(directory, "cleanup.mjs");
    writeFileSync(
      preload,
      `
const kill = process.kill;
process.kill = (pid, signal) => {
  if (signal === "SIGKILL") throw Object.assign(new Error("kill EPERM"), {code: "EPERM"});
  return kill(pid, signal);
};
`,
    );
    const fixture = join(directory, "fake-go.ts");
    writeFileSync(
      fixture,
      `
import { writeFileSync } from "node:fs";
if (process.argv[2] === "list") {
  console.log(process.env.INVENTORY);
} else if (process.argv.some(a => a.startsWith("-list="))) {
  console.log(process.env.LISTING);
} else {
  process.on("SIGTERM", () => { writeFileSync("joined", "yes"); process.exit(0); });
  console.log("active target output");
  setInterval(() => {}, 1000);
  writeFileSync("started", "yes");
}
`,
    );
    writeFileSync(
      join(directory, "go"),
      `#!/bin/sh\nexec "${process.execPath}" "${fixture}" "$@"\n`,
      { mode: 0o755 },
    );
    const ready = Promise.withResolvers<void>();
    const watcher = watch(directory, (_, name) => {
      if (name === "started") ready.resolve();
    });
    const child = spawn(
      process.execPath,
      [
        ...(denied ? ["--import", preload] : []),
        fileURLToPath(new URL("go-fuzz.ts", import.meta.url)),
        "--tnl-fuzz-time=10m",
        `--tnl-fuzz-report=${join(directory, "report")}`,
      ],
      {
        cwd: directory,
        stdio: "ignore",
        env: {
          ...process.env,
          PATH: `${directory}:${process.env.PATH}`,
          INVENTORY: JSON.stringify({ path: pkg, directory, files: "a_test.go" }),
          LISTING: JSON.stringify({ Package: pkg, Output: "FuzzA\n" }),
        },
      },
    );
    const closed = new Promise<number | null>((accept, reject) => {
      child.once("error", reject);
      child.once("close", accept);
    });
    const timeout = setTimeout(() => ready.reject(new Error("fake Go target did not start")), 5000);
    try {
      await ready.promise;
      child.kill("SIGTERM");
      expect(await closed).toBe(1);
      expect(readFileSync(join(directory, "joined"), "utf8")).toBe("yes");
      expect(readFileSync(join(directory, "report", "0-FuzzA.log"), "utf8")).toContain(
        "active target output",
      );
      const summary = JSON.parse(readFileSync(join(directory, "report", "summary.json"), "utf8"));
      expect(summary.status).toBe("failed");
      expect(summary.results).toEqual([
        {
          package: pkg,
          name: "FuzzA",
          status: "failed",
          error: denied
            ? "Error: Go fuzz subprocess cancelled; cleanup: SIGKILL: Error: kill EPERM"
            : "Error: Go fuzz subprocess cancelled",
        },
      ]);
    } finally {
      clearTimeout(timeout);
      watcher.close();
      child.kill("SIGTERM");
      await closed;
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
