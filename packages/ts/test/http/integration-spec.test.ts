import { expect, test } from "vitest";
import { integrationSpecSchema } from "../../src/internal/management/zod.gen.js";

const spec = (name: string) => ({ name, provider: "host", compute: "host" });

test.each(["aws", "fly", "hetzner", "local", "private-cloud-2", "a", "a".repeat(32)])(
  "integration names accept a bounded label %s",
  (name) => {
    expect(integrationSpecSchema.parse(spec(name))).toEqual(spec(name));
  },
);

test.each([
  "",
  "AWS",
  "-aws",
  "aws-",
  "2cloud",
  "private cloud",
  "cloud/name",
  "cloud\nname",
  "a".repeat(33),
])("integrations reject invalid name %j", (name) => {
  const result = integrationSpecSchema.safeParse(spec(name));
  expect(result.success).toBe(false);
  if (!result.success)
    for (const issue of result.error.issues) expect(issue.path).toEqual(["name"]);
});
