import { execFileSync, spawnSync } from "node:child_process";
import { parseArgs } from "node:util";

export interface GoPackage {
  path: string;
  tests: number;
}

type Mode = "routine" | "race";

// Rounded package seconds from checks run 50179973844 (macOS and Linux race).
// Update the outliers from package-level pass events, not the sum of subtests.
const estimates = new Map<string, Record<Mode, number>>([
  ["cmd/tnl", { routine: 60, race: 150 }],
  ["internal/client/auth", { routine: 10, race: 55 }],
  ["internal/client/project", { routine: 10, race: 15 }],
  ["internal/client/project/meta", { routine: 10, race: 2 }],
  ["internal/client/state", { routine: 25, race: 175 }],
  ["internal/connector", { routine: 15, race: 30 }],
  ["internal/connector/stream", { routine: 30, race: 105 }],
  ["internal/daemon", { routine: 10, race: 25 }],
  ["internal/ingress", { routine: 15, race: 25 }],
  ["internal/installed", { routine: 25, race: 130 }],
  ["internal/publisher/app", { routine: 5, race: 80 }],
  ["internal/publisher/integrations", { routine: 5, race: 40 }],
  ["internal/publisher/invocation", { routine: 15, race: 150 }],
  ["internal/publisher/local", { routine: 15, race: 60 }],
  ["internal/publisher/service", { routine: 55, race: 280 }],
]);

function packageWeight(pkg: GoPackage, mode: Mode): number {
  const estimate = estimates.get(pkg.path.replace("github.com/madebyentropy/tnl/", ""));
  // Cap file counts: some large packages mostly contain opt-in integration tests.
  const fallback = mode === "race" ? Math.min(15, pkg.tests) : Math.min(8, pkg.tests / 3);
  return 1 + (estimate?.[mode] ?? fallback);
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

export function packageShards(
  packages: GoPackage[],
  count: number,
  mode: Mode = "routine",
): string[][] {
  if (!Number.isSafeInteger(count) || count < 1 || count > 64 || packages.length < count) {
    throw new Error("package shard count must be 1 through 64 and select at least one package");
  }
  const shards = Array.from({ length: count }, () => ({ weight: 0, packages: [] as string[] }));
  // Start the longest packages first so they overlap the smaller ones.
  const ordered = packages
    .map((pkg) => ({ path: pkg.path, weight: packageWeight(pkg, mode) }))
    .sort((a, b) => b.weight - a.weight || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  for (const pkg of ordered) {
    const shard = shards.reduce((lightest, current) =>
      current.weight < lightest.weight ? current : lightest,
    );
    shard.packages.push(pkg.path);
    shard.weight += pkg.weight;
  }
  return shards.map((shard) => shard.packages);
}

export function selectPackageShard(
  packages: GoPackage[],
  value: string,
  mode: Mode = "routine",
): string[] {
  const match = /^([1-9]\d*)\/([1-9]\d*)$/.exec(value);
  if (!match) throw new Error("-tnl-test-shard must be 1/N through N/N");
  const index = Number(match[1]);
  const count = Number(match[2]);
  if (index > count) throw new Error("-tnl-test-shard index exceeds its shard count");
  const selected = packageShards(packages, count, mode)[index - 1];
  if (!selected) throw new Error("package shard selected no packages");
  return selected;
}

if (import.meta.main) {
  const { values } = parseArgs({
    options: {
      "tnl-test-shard": { type: "string", default: "1/1" },
      "tnl-race": { type: "boolean" },
    },
  });
  const flags = values["tnl-race"] ? ["-race"] : [];
  const inventory = execFileSync(
    "go",
    [
      "list",
      ...flags,
      "-f",
      '{"path":{{printf "%q" .ImportPath}},"tests":{{len .TestGoFiles}},"external":{{len .XTestGoFiles}}}',
      "./...",
      "./pkg/tnl/testdata/publicapi",
    ],
    { encoding: "utf8" },
  );
  const packages = parsePackages(inventory);
  const selected = selectPackageShard(
    packages,
    values["tnl-test-shard"],
    values["tnl-race"] ? "race" : "routine",
  );
  console.error(
    `Go package shard ${values["tnl-test-shard"]}: ${selected.length}/${packages.length} packages`,
  );
  const result = spawnSync("go", ["test", ...flags, "-json", ...selected], { stdio: "inherit" });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
}
