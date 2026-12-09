import { createHash } from "node:crypto";
import { expect, test } from "vitest";
import { verifySDKArtifact } from "./sdk-artifact.ts";

const bytes = Buffer.from("fixture SDK archive");
const revision = "a".repeat(40);
const manifest = {
  schema: 1,
  revision,
  node: process.version,
  sha256: createHash("sha256").update(bytes).digest("hex"),
};

test("accepts only this checkout's intact SDK build", () => {
  expect(() => verifySDKArtifact(manifest, bytes, revision, process.version)).not.toThrow();
});

test.each([
  { schema: 2 },
  { revision: "b".repeat(40) },
  { node: "other" },
  { sha256: "0".repeat(64) },
  { extra: "not part of the contract" },
])("rejects incompatible or altered SDK manifests: %j", (change) => {
  expect(() =>
    verifySDKArtifact({ ...manifest, ...change }, bytes, revision, process.version),
  ).toThrow();
});

test("rejects corrupted SDK archive bytes", () => {
  expect(() =>
    verifySDKArtifact(manifest, Buffer.from("changed"), revision, process.version),
  ).toThrow();
});
