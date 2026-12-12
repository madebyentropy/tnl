import { createHash } from "node:crypto";
import { expect, test } from "vitest";
import { verifyPortableBuild } from "./portable-sdk-build.ts";

test("fixture reuse requires the same revision, toolchains, build flags, and both exact artifacts", () => {
  const inputs = {
    revision: "a".repeat(40),
    go: "go1.27.5",
    optimizer: "wasm-opt 126",
    goflags: "",
    experiment: "",
    gowasm: "",
  };
  const files = { connector: new Uint8Array([1]), publisher: new Uint8Array([2]) };
  const manifest = {
    schema: 1,
    ...inputs,
    files: Object.fromEntries(
      Object.entries(files).map(([role, bytes]) => [
        role,
        createHash("sha256").update(bytes).digest("hex"),
      ]),
    ),
  };
  expect(() => verifyPortableBuild(manifest, inputs, files)).not.toThrow();
  for (const key of Object.keys(inputs)) {
    expect(() =>
      verifyPortableBuild({ ...manifest, [key]: "b".repeat(40) }, inputs, files),
    ).toThrow();
  }
  for (const role of ["connector", "publisher"])
    expect(() =>
      verifyPortableBuild(manifest, inputs, { ...files, [role]: new Uint8Array([3]) }),
    ).toThrow();
  expect(() => verifyPortableBuild({ ...manifest, schema: 2 }, inputs, files)).toThrow();
});
