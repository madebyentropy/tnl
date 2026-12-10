import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "vitest";
import { writeDependencyLicenses } from "./node-licenses.ts";

test("includes hyphenated license names without dropping the original text", async ({
  onTestFinished,
}) => {
  const directory = await mkdtemp(path.join(tmpdir(), "tnl-node-licenses-"));
  onTestFinished(() => rm(directory, { recursive: true, force: true }));
  const dependency = path.join(directory, "node_modules", "fixture-punycode");
  await mkdir(dependency, { recursive: true });
  await writeFile(
    path.join(directory, "package.json"),
    JSON.stringify({ name: "fixture", dependencies: { "fixture-punycode": "1.0.0" } }),
  );
  await writeFile(
    path.join(dependency, "package.json"),
    JSON.stringify({ name: "fixture-punycode", version: "1.0.0", license: "MIT" }),
  );
  const license = "Copyright fixture owner\n\nfixture license terms\n";
  await writeFile(path.join(dependency, "LICENSE-MIT.txt"), license);
  await writeFile(path.join(dependency, "NOTICE.txt"), "fixture notice\n");
  const output = path.join(directory, "licenses.txt");
  await writeDependencyLicenses(directory, output);
  const text = await readFile(output, "utf8");
  expect(text).toContain("package: fixture-punycode\nversion: 1.0.0\nlicense: MIT");
  expect(text).toContain(`LICENSE-MIT.txt\n\n${license}`);
  expect(text).toContain("NOTICE.txt\n\nfixture notice");
});
