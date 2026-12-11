import { execFileSync, spawnSync } from "node:child_process";
import { parseArgs } from "node:util";

export interface GoPackage {
  path: string;
  tests: number;
}

export function parsePackages(output: string): GoPackage[] {
  const packages = output
    .trim()
    .split("\n")
    .map((line): GoPackage => {
      const value: unknown = JSON.parse(line);
      if (
        typeof value !== "object" ||
        value === null ||
        !("path" in value) ||
        typeof value.path !== "string" ||
        !/^github\.com\/madebyentropy\/tnl(?:\/[\w./-]+)?$/.test(value.path) ||
        !("tests" in value) ||
        typeof value.tests !== "number" ||
        !Number.isSafeInteger(value.tests) ||
        value.tests < 0
      ) {
        throw new Error("invalid Go package inventory");
      }
      const external = "external" in value ? value.external : 0;
      if (typeof external !== "number" || !Number.isSafeInteger(external) || external < 0) {
        throw new Error("invalid Go external-test inventory");
      }
      return { path: value.path, tests: value.tests + external };
    });
  if (new Set(packages.map((pkg) => pkg.path)).size !== packages.length) {
    throw new Error("duplicate Go package in inventory");
  }
  return packages;
}

export function packageShards(packages: GoPackage[], count: number): string[][] {
  if (!Number.isSafeInteger(count) || count < 1 || count > 64 || packages.length < count) {
    throw new Error("package shard count must be 1 through 64 and select at least one package");
  }
  const shards = Array.from({ length: count }, () => ({ weight: 0, packages: [] as string[] }));
  // assign larger test packages first. every shard uses the same inventory.
  const ordered = [...packages].sort(
    (a, b) => b.tests - a.tests || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0),
  );
  for (const pkg of ordered) {
    const shard = shards.reduce((lightest, current) =>
      current.weight < lightest.weight ? current : lightest,
    );
    shard.packages.push(pkg.path);
    shard.weight += pkg.tests + 1;
  }
  return shards.map((shard) => shard.packages.sort());
}

export function selectPackageShard(packages: GoPackage[], value: string): string[] {
  const match = /^([1-9]\d*)\/([1-9]\d*)$/.exec(value);
  if (!match) throw new Error("-tnl-test-shard must be 1/N through N/N");
  const index = Number(match[1]);
  const count = Number(match[2]);
  if (index > count) throw new Error("-tnl-test-shard index exceeds its shard count");
  const selected = packageShards(packages, count)[index - 1];
  if (!selected) throw new Error("package shard selected no packages");
  return selected;
}

if (import.meta.main) {
  const { values } = parseArgs({
    options: { "tnl-test-shard": { type: "string", default: "1/1" } },
  });
  const inventory = execFileSync(
    "go",
    [
      "list",
      "-f",
      '{"path":{{printf "%q" .ImportPath}},"tests":{{len .TestGoFiles}},"external":{{len .XTestGoFiles}}}',
      "./...",
      "./pkg/tnl/testdata/publicapi",
    ],
    { encoding: "utf8" },
  );
  const packages = parsePackages(inventory);
  const selected = selectPackageShard(packages, values["tnl-test-shard"]);
  console.error(
    `Go package shard ${values["tnl-test-shard"]}: ${selected.length}/${packages.length} packages`,
  );
  const result = spawnSync("go", ["test", "-json", ...selected], { stdio: "inherit" });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
}
