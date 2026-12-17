/// <reference types="bun" />
import assert from "node:assert/strict";
import { createPrivateKey, X509Certificate } from "node:crypto";
import { createInterface } from "node:readline";

const bun = process.argv[3] === "bun";
const sdk = bun ? await import("@madebyentropy/tnl/bun") : await import("@madebyentropy/tnl/node");
const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();
const instance = process.argv[4];
const controlUrl = process.argv[2];
const service = process.argv[5];
const project = process.argv[6];
const phase = process.argv[7];
assert.ok(instance && controlUrl && service && project && phase);
const owner = await sdk.publisher({
  project,
  environment: "production",
  ...(phase === "initial" ? { controlUrl, integration: "office" } : {}),
});
let releaseStream: (() => void) | undefined;
const handler = (request: Request) => {
  if (new URL(request.url).pathname === "/drain")
    return new Response(
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("first\n"));
          releaseStream = () => {
            releaseStream = undefined;
            controller.enqueue(new TextEncoder().encode("last\n"));
            controller.close();
          };
        },
      }),
    );
  return new Response(`${instance}:${phase}`, {
    headers: {
      "X-Observed-Headers": JSON.stringify(Object.fromEntries(request.headers)),
    },
  });
};
// the first Bun publication uses the SDK's Fetch adapter; reopening also
// exercises its native Bun.serve listener overload with a fresh identity.
const server =
  bun && phase === "reopened"
    ? Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: handler })
    : undefined;
let retired = false;
try {
  const publication =
    server === undefined
      ? await (await import("@madebyentropy/tnl/node")).publish(owner, service, handler)
      : await (await import("@madebyentropy/tnl/bun")).publish(owner, service, server);
  if (service === "internal")
    assert.ok(!("url" in publication) && !("publisherURL" in publication));
  const snapshot = await publication.exportCertificate();
  const leaf = new X509Certificate(snapshot.certificate.certificatePEM);
  assert.ok(leaf.checkPrivateKey(createPrivateKey(snapshot.certificate.privateKeyPEM)));
  assert.ok(snapshot.expiresAt > Date.now());
  console.log(
    JSON.stringify({
      identity: owner.publisherIdentityID,
      url: publication.url,
      publisher_url: publication.publisherURL,
      certificate_sha256: leaf.fingerprint256.replaceAll(":", "").toLowerCase(),
    }),
  );
  let closing: Promise<void> | undefined;
  for await (const command of lines) {
    if (command === "drain") {
      closing ??= publication.close();
      void closing.catch(() => {});
    } else if (command === "release") {
      releaseStream?.();
    } else if (command === "retired") {
      retired = true;
      await assert.rejects(publication.wait());
    } else throw new Error("unknown fixture command");
  }
  releaseStream?.();
  if (!retired) await (closing ?? publication.close());
  await assert.rejects(publication.exportCertificate(), { code: "sdk.certificate_unavailable" });
} finally {
  input.close();
  try {
    if (retired) await assert.rejects(owner.close(), AggregateError);
    else await owner.close();
  } finally {
    await server?.stop(true);
  }
}
