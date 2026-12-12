import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import type { Readable } from "node:stream";
import { parseArgs } from "node:util";

export interface FuzzTarget {
  package: string;
  name: string;
  directory: string;
}

const packageName = /^github\.com\/madebyentropy\/tnl(?:\/[\w./-]+)?$/;
const fuzzName = /^Fuzz[A-Za-z0-9_]+$/;

export function fuzzDuration(value: string): number {
  const match = /^([1-9]\d*)(s|m)$/.exec(value);
  if (!match) throw new Error("fuzz time must be whole seconds or minutes, such as 15s or 10m");
  const seconds = Number(match[1]) * (match[2] === "m" ? 60 : 1);
  if (!Number.isSafeInteger(seconds) || seconds > 1800) {
    throw new Error("fuzz time must be between 1s and 30m per target");
  }
  return seconds;
}

export function selectFuzzTargets(
  targets: FuzzTarget[],
  pattern: string,
  shard: string,
): FuzzTarget[] {
  const match = /^([1-9]\d*)\/([1-9]\d*)$/.exec(shard);
  if (!match) throw new Error("-tnl-test-shard must be 1/N through N/N");
  const index = Number(match[1]);
  const count = Number(match[2]);
  if (index > count || count > 64) throw new Error("invalid fuzz shard");
  const include = new RegExp(pattern);
  const ordered = [...targets]
    .filter((target) => include.test(target.name))
    .sort((a, b) => `${a.package}/${a.name}`.localeCompare(`${b.package}/${b.name}`, "en"));
  if (
    new Set(ordered.map((target) => `${target.package}/${target.name}`)).size !== ordered.length
  ) {
    throw new Error("duplicate fuzz target");
  }
  const selected = ordered.filter(
    (target) =>
      createHash("sha256").update(`${target.package}/${target.name}`).digest().readUInt32BE(0) %
        count ===
      index - 1,
  );
  if (selected.length === 0) throw new Error("fuzz selection contains no targets");
  return selected;
}

interface GoPackage {
  path: string;
  directory: string;
  files: string;
}

export function parseFuzzPackages(output: string): GoPackage[] {
  return output
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => {
      const value: unknown = JSON.parse(line);
      if (
        typeof value !== "object" ||
        value === null ||
        !("path" in value) ||
        typeof value.path !== "string" ||
        !packageName.test(value.path) ||
        !("directory" in value) ||
        typeof value.directory !== "string" ||
        !("files" in value) ||
        typeof value.files !== "string" ||
        value.files.split("|").some((file) => file !== "" && !/^[\w.-]+_test\.go$/.test(file))
      )
        throw new Error("invalid Go fuzz package inventory");
      return { path: value.path, directory: value.directory, files: value.files };
    });
}

export function parseFuzzListing(output: string, packages: GoPackage[]): FuzzTarget[] {
  const directories = new Map(packages.map((pkg) => [pkg.path, pkg.directory]));
  const targets = new Map<string, FuzzTarget>();
  for (const line of output.trim().split("\n").filter(Boolean)) {
    const event: unknown = JSON.parse(line);
    if (
      typeof event !== "object" ||
      event === null ||
      !("Package" in event) ||
      typeof event.Package !== "string" ||
      !("Output" in event) ||
      typeof event.Output !== "string"
    )
      continue;
    const name = event.Output.trim();
    const directory = directories.get(event.Package);
    if (directory && fuzzName.test(name)) {
      targets.set(`${event.Package}/${name}`, { package: event.Package, name, directory });
    }
  }
  return [...targets.values()];
}

export function watchGoDeadline(
  stdout: Readable,
  targetTimeout: number | undefined,
  expired: (reason: string) => void,
): () => void {
  const start = (phase: string, ms: number) =>
    setTimeout(() => {
      stdout.off("data", running);
      expired(`${phase} exceeded ${ms / 1000}s`);
    }, ms);
  // go test -fuzz rebuilds dependencies with instrumentation. -v streams
  // the run header before the target starts, even for a silent target.
  let timer = start(targetTimeout === undefined ? "Go fuzz discovery" : "Go fuzz build", 600_000);
  function running() {
    if (targetTimeout === undefined) return;
    clearTimeout(timer);
    timer = start("Go fuzz target", targetTimeout);
  }
  if (targetTimeout !== undefined) stdout.once("data", running);
  return () => {
    stdout.off("data", running);
    clearTimeout(timer);
  };
}

async function go(
  arguments_: string[],
  signal: AbortSignal,
  log?: string,
  targetTimeout?: number,
): Promise<{ output: string; status: number }> {
  return new Promise((accept, reject) => {
    const child = spawn("go", arguments_, {
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    let failure: Error | undefined;
    const cleanupErrors: string[] = [];
    let escalation: ReturnType<typeof setTimeout> | undefined;
    const kill = (value: NodeJS.Signals) => {
      try {
        if (process.platform !== "win32" && child.pid) process.kill(-child.pid, value);
        else child.kill(value);
      } catch (error) {
        if (error instanceof Error && "code" in error && error.code === "ESRCH") return;
        // a signal error in a timer or close callback must not bypass the report.
        cleanupErrors.push(`${value}: ${String(error)}`);
      }
    };
    const stop = () => {
      failure ??= new Error("Go fuzz subprocess cancelled");
      kill("SIGTERM");
      escalation ??= setTimeout(() => kill("SIGKILL"), 5000);
    };
    const clearDeadline = watchGoDeadline(child.stdout, targetTimeout, (reason) => {
      failure ??= new Error(reason);
      stop();
    });
    signal.addEventListener("abort", stop, { once: true });
    if (signal.aborted) stop();
    if (log) writeFileSync(log, "");
    child.stdout.on("data", (data: Buffer) => {
      output += data.toString();
      if (log) {
        appendFileSync(log, data);
        process.stdout.write(data);
      }
    });
    child.stderr.on("data", (data: Buffer) => {
      output += data.toString();
      if (log) {
        appendFileSync(log, data);
        process.stderr.write(data);
      }
    });
    child.once("error", (error) => {
      failure = error;
    });
    child.once("close", (status, childSignal) => {
      clearDeadline();
      clearTimeout(escalation);
      signal.removeEventListener("abort", stop);
      if (failure) {
        // the go driver may exit before its test binary or fuzz workers.
        // fence the whole owned process group before returning to the runner.
        kill("SIGKILL");
        reject(
          cleanupErrors.length
            ? new Error(`${failure.message}; cleanup: ${cleanupErrors.join("; ")}`, {
                cause: failure,
              })
            : failure,
        );
      } else if (childSignal) {
        reject(new Error(`go ${arguments_[0]} terminated by ${childSignal}`));
      } else {
        accept({ output, status: status ?? 1 });
      }
    });
  });
}

async function discover(packages: string[], signal: AbortSignal): Promise<FuzzTarget[]> {
  const inventory = await go(
    [
      "list",
      "-f",
      '{"path":{{printf "%q" .ImportPath}},"directory":{{printf "%q" .Dir}},"files":{{printf "%q" (printf "%s|%s" (join .TestGoFiles "|") (join .XTestGoFiles "|"))}}}',
      ...packages,
    ],
    signal,
  );
  if (inventory.status !== 0) throw new Error(`Go package discovery failed:\n${inventory.output}`);
  // every fuzz declaration contains the literal prefix. skip linking and
  // launching packages without it; only go test -list decides which targets exist.
  const candidates = parseFuzzPackages(inventory.output).filter((pkg) =>
    pkg.files
      .split("|")
      .some((file) => file && readFileSync(join(pkg.directory, file)).includes("Fuzz")),
  );
  if (!candidates.length) throw new Error("no fuzz packages discovered");
  console.error(`Listing fuzz targets in ${candidates.length} packages`);
  const listing = await go(
    ["test", "-json", "-list=^Fuzz", "-run=^$", ...candidates.map((pkg) => pkg.path)],
    signal,
  );
  if (listing.status !== 0) throw new Error(`Go fuzz discovery failed:\n${listing.output}`);
  return parseFuzzListing(listing.output, candidates);
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      "tnl-fuzz-time": { type: "string", default: "15s" },
      "tnl-fuzz-packages": { type: "string", default: "./..." },
      "tnl-fuzz-run": { type: "string", default: "^Fuzz" },
      "tnl-test-shard": { type: "string", default: "1/1" },
      "tnl-fuzz-report": { type: "string" },
    },
  });
  const report = values["tnl-fuzz-report"] ? resolve(values["tnl-fuzz-report"]) : undefined;
  if (report) mkdirSync(report, { recursive: true });
  const results: Array<{ package: string; name: string; status: string; error?: string }> = [];
  let active: FuzzTarget | undefined;
  const save = (status: string, error?: string) => {
    if (report)
      writeFileSync(
        join(report, "summary.json"),
        JSON.stringify(
          {
            schema: 1,
            status,
            shard: values["tnl-test-shard"],
            time: values["tnl-fuzz-time"],
            results,
            active,
            error,
          },
          null,
          2,
        ),
      );
  };
  const controller = new AbortController();
  const cancel = () => controller.abort();
  process.once("SIGINT", cancel);
  process.once("SIGTERM", cancel);
  try {
    save("running");
    const seconds = fuzzDuration(values["tnl-fuzz-time"]);
    const packages = values["tnl-fuzz-packages"].trim().split(/\s+/);
    if (packages.some((pkg) => !/^(?:\.\/|github\.com\/madebyentropy\/tnl)[\w./-]*$/.test(pkg))) {
      throw new Error("invalid fuzz package selection");
    }
    const targets = await discover(packages, controller.signal);
    const selected = selectFuzzTargets(targets, values["tnl-fuzz-run"], values["tnl-test-shard"]);
    console.error(
      `Fuzz shard ${values["tnl-test-shard"]}: ${selected.length}/${targets.length} targets, ${values["tnl-fuzz-time"]} each`,
    );
    for (const [index, target] of selected.entries()) {
      controller.signal.throwIfAborted();
      active = target;
      save("running");
      console.error(`\n[${index + 1}/${selected.length}] ${target.package} ${target.name}`);
      const arguments_ = [
        "test",
        target.package,
        "-v",
        "-run=^$",
        `-fuzz=^${target.name}$`,
        `-fuzztime=${values["tnl-fuzz-time"]}`,
        "-fuzzminimizetime=20s",
        "-parallel=2",
        `-timeout=${seconds + 120}s`,
      ];
      try {
        const result = await go(
          arguments_,
          controller.signal,
          report ? join(report, `${index}-${target.name}.log`) : undefined,
          (seconds + 180) * 1000,
        );
        if (!report) process.stdout.write(result.output);
        results.push({
          package: target.package,
          name: target.name,
          status: result.status === 0 ? "passed" : "failed",
        });
      } catch (error) {
        results.push({
          package: target.package,
          name: target.name,
          status: "failed",
          error: String(error),
        });
      }
      const corpus = join(target.directory, "testdata", "fuzz", target.name);
      if (report && existsSync(corpus)) {
        cpSync(corpus, join(report, "reproducers", target.package, target.name), {
          recursive: true,
        });
      }
      active = undefined;
      save("running");
    }
    const failed = results.filter((result) => result.status !== "passed");
    save(failed.length ? "failed" : "passed");
    console.error(
      `\nFuzz results: ${results.length - failed.length} passed, ${failed.length} failed`,
    );
    if (failed.length) process.exitCode = 1;
  } catch (error) {
    save("failed", String(error));
    throw error;
  } finally {
    process.removeListener("SIGINT", cancel);
    process.removeListener("SIGTERM", cancel);
  }
}

if (import.meta.main) {
  await main().catch((error: unknown) => {
    console.error(error);
    process.exitCode = 1;
  });
}
