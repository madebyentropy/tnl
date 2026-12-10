import { readFile } from "node:fs/promises";
import { expect, test } from "vitest";

test.each(["main", "post"])("%s retains licenses for shared hostname validation", async (entry) => {
  const licenses = await readFile(
    new URL(`../dist/${entry}/licenses.txt`, import.meta.url),
    "utf8",
  );
  for (const name of ["@actions/core", "zod", "tr46", "punycode"])
    expect(licenses).toContain(`package: ${name}\n`);
  expect(licenses).toContain("LICENSE-MIT.txt");
  expect(licenses).toContain("Copyright Mathias Bynens");
});
