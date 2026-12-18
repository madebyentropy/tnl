import assert from "node:assert/strict";

const useBun = process.argv[3] === "bun";
const { publisher, TnlError } = useBun
  ? await import("@madebyentropy/tnl/bun")
  : await import("@madebyentropy/tnl/node");

const controlUrl = process.argv[2];
assert.ok(controlUrl);
const selection = { project: "acme/example", environment: "production" };
await assert.rejects(
  // @ts-expect-error earlier clients may still supply enrollment options.
  publisher({ ...selection, enrollment: () => "stale" }),
  { code: "sdk.configuration_invalid" },
);
const first = await publisher({ ...selection, controlUrl, integration: "office" });
try {
  await assert.rejects(
    useBun
      ? (await import("@madebyentropy/tnl/bun")).publish(
          first,
          "unapproved",
          () => new Response("unused"),
        )
      : (await import("@madebyentropy/tnl/node")).publish(
          first,
          "unapproved",
          () => new Response("unused"),
        ),
    (cause: unknown) => cause instanceof TnlError && cause.code === "sdk.request_rejected",
  );
} finally {
  await first.close();
}
const second = await publisher(selection);
try {
  assert.notEqual(second.publisherIdentityID, first.publisherIdentityID);
  assert.equal(second.environmentID, first.environmentID);
  assert.equal(second.controlUrl, controlUrl);
} finally {
  await second.close();
}
