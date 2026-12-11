import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test } from "vitest";
import { parse } from "yaml";
import { z } from "zod";

const action = z
  .object({
    runs: z.object({
      steps: z.array(
        z.object({
          name: z.string(),
          if: z.string().optional(),
          uses: z.string().optional(),
          run: z.string().optional(),
          env: z.record(z.string(), z.string()).optional(),
        }),
      ),
    }),
  })
  .parse(parse(readFileSync(".github/actions/setup/action.yml", "utf8")));
const step = action.runs.steps.find(
  (step) => step.name === "Install tools with Homebrew mise on the reference Mac",
);
const directories: string[] = [];
afterEach(() => {
  for (const path of directories.splice(0)) rmSync(path, { recursive: true });
});

test("the self-hosted Mac uses only Homebrew's mise; hosted setup is unchanged", () => {
  expect(step?.if).toBe("runner.environment == 'self-hosted' && runner.os == 'macOS'");
  expect(action.runs.steps.find((step) => step.uses?.startsWith("jdx/mise-action@"))?.if).toBe(
    "runner.environment != 'self-hosted' || runner.os != 'macOS'",
  );
  expect(step?.run).not.toMatch(/curl|wget|\.local\/bin\/mise/);
});

test("installs exactly the selected tools and exposes their binaries to later steps", () => {
  const path = mkdtempSync(join(tmpdir(), "tnl-homebrew-mise-"));
  directories.push(path);
  const bin = join(path, "bin");
  const prefix = join(path, "brew-mise");
  mkdirSync(bin);
  mkdirSync(join(prefix, "bin"), { recursive: true });
  writeFileSync(
    join(bin, "brew"),
    '#!/bin/bash\n[[ "$*" = "--prefix mise" ]] || exit 1\nprintf "%s\\n" "$BREW_MISE_PREFIX"\n',
  );
  writeFileSync(
    join(prefix, "bin/mise"),
    `#!/bin/bash
printf '%s\\n' "$*" >> "$MISE_CALLS"
if [[ "$1" = bin-paths ]]; then
  printf '%s\\n' "$BREW_MISE_PREFIX/go/bin" "$BREW_MISE_PREFIX/node/bin"
fi
`,
  );
  chmodSync(join(bin, "brew"), 0o755);
  chmodSync(join(prefix, "bin/mise"), 0o755);
  const environment = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    BREW_MISE_PREFIX: prefix,
    MISE_TOOLS: "go node task",
    MISE_CALLS: join(path, "calls"),
    GITHUB_PATH: join(path, "github-path"),
  };
  const command = z.string().parse(step?.run);
  const result = spawnSync("bash", ["-e", "-o", "pipefail", "-c", command], {
    env: environment,
    encoding: "utf8",
  });
  expect(result.status, result.stderr).toBe(0);
  expect(readFileSync(environment.MISE_CALLS, "utf8")).toBe(
    "trust\ninstall go node task\nbin-paths go node task\n",
  );
  expect(readFileSync(environment.GITHUB_PATH, "utf8").trim().split("\n")).toEqual([
    join(prefix, "bin"),
    join(prefix, "go/bin"),
    join(prefix, "node/bin"),
  ]);
  rmSync(join(prefix, "bin/mise"));
  const missing = spawnSync("bash", ["-e", "-o", "pipefail", "-c", command], {
    env: environment,
    encoding: "utf8",
  });
  expect(missing.status).not.toBe(0);
});
