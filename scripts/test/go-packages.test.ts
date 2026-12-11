import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import { packageShards, parsePackages, selectPackageShard } from "./go-packages.ts";

const root = "github.com/madebyentropy/tnl";
const packages = [
  { path: `${root}/cmd/tnl`, tests: 100 },
  { path: `${root}/internal/publisher/service`, tests: 80 },
  { path: `${root}/internal/connector/stream`, tests: 60 },
  { path: `${root}/internal/client/state`, tests: 40 },
  { path: `${root}/pkg/tnl/testdata/publicapi`, tests: 0 },
  { path: `${root}/pkg/api/generated`, tests: 0 },
];

describe("routine Go package shards", () => {
  test("cover every package and the public SDK example exactly once", () => {
    for (const count of [1, 2, 3, packages.length]) {
      const shards = packageShards(packages, count);
      expect(shards.every((shard) => shard.length > 0)).toBe(true);
      expect(shards.flat().sort()).toEqual(packages.map((pkg) => pkg.path).sort());
      expect(new Set(shards.flat()).size).toBe(packages.length);
      for (let index = 1; index <= count; index++) {
        expect(selectPackageShard(packages, `${index}/${count}`)).toEqual(shards[index - 1]);
      }
    }
  });

  test("keep the largest packages apart and ignore discovery order", () => {
    const shards = packageShards(packages, 2);
    expect(shards).toEqual(packageShards([...packages].reverse(), 2));
    expect(shards.find((shard) => shard.includes(`${root}/cmd/tnl`))).not.toContain(
      `${root}/internal/publisher/service`,
    );
  });

  test("reject invalid and empty selections", () => {
    for (const value of ["0/2", "3/2", "1/0", "1/65", "1/7", "1", "1/2/3", "01/2"]) {
      expect(() => selectPackageShard(packages, value)).toThrow();
    }
  });

  test("validate the discovered inventory instead of trusting JSON fields", () => {
    expect(parsePackages(packages.map((pkg) => JSON.stringify(pkg)).join("\n"))).toEqual(packages);
    expect(parsePackages(`{"path":"${root}/external","tests":2,"external":3}`)).toEqual([
      { path: `${root}/external`, tests: 5 },
    ]);
    for (const value of [
      "",
      "null",
      "{}",
      '{"path":"-run=none","tests":1}',
      `{"path":"${root}/cmd/tnl","tests":-1}`,
      `{"path":"${root}/cmd/tnl","tests":"1"}`,
      `{"path":"${root}/cmd/tnl","tests":1,"external":-1}`,
    ]) {
      expect(() => parsePackages(value)).toThrow();
    }
    expect(() =>
      parsePackages(`${JSON.stringify(packages[0])}\n${JSON.stringify(packages[0])}`),
    ).toThrow("duplicate");
  });

  test.each([0, 7])(
    "the runner includes the SDK example and retains test exit status %i",
    (status) => {
      const directory = mkdtempSync(join(tmpdir(), "tnl-go-shards-"));
      try {
        const calls = join(directory, "calls");
        writeFileSync(
          join(directory, "go"),
          `#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
if [ "$1" = list ]; then printf '%s\\n' "$INVENTORY"; exit 0; fi
exit "$TEST_STATUS"
`,
          { mode: 0o755 },
        );
        const result = spawnSync(
          process.execPath,
          [fileURLToPath(new URL("go-packages.ts", import.meta.url)), "--tnl-test-shard=1/2"],
          {
            cwd: directory,
            encoding: "utf8",
            env: {
              ...process.env,
              PATH: `${directory}:${process.env.PATH}`,
              CALLS: calls,
              INVENTORY: packages.map((pkg) => JSON.stringify(pkg)).join("\n"),
              TEST_STATUS: String(status),
            },
          },
        );
        expect(result.status, result.stderr).toBe(status);
        const commands = readFileSync(calls, "utf8").trim().split("\n");
        expect(commands[0]).toContain("./... ./pkg/tnl/testdata/publicapi");
        expect(commands[1]).toBe(`test -json ${selectPackageShard(packages, "1/2").join(" ")}`);
      } finally {
        rmSync(directory, { recursive: true, force: true });
      }
    },
  );
});
