/// <reference types="bun" />
import assert from "node:assert/strict";
import { createPrivateKey, X509Certificate } from "node:crypto";
import { createInterface } from "node:readline";

const bun = process.argv[3] === "bun";
const sdk = bun ? await import("@madebyentropy/tnl/bun") : await import("@madebyentropy/tnl/node");
const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();
const key = await lines.next();
assert.ok(!key.done);
const instance = process.argv[4];
const controlUrl = process.argv[2];
const service = process.argv[5];
assert.ok(instance && controlUrl && service);
const owner = await sdk.publisher({
  instance,
  ...(key.value === "" ? {} : { controlUrl }),
  enrollment: () => {
    if (!key.value) throw new Error("saved publisher asked for bootstrap");
    return key.value;
  },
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
  return new Response(`${instance}:${key.value ? "initial" : "reopened"}`, {
    headers: {
      "X-Observed-Visitor": request.headers.get("Tnl-Visitor-Connection-Id") ?? "",
      "X-Observed-Access": request.headers.get("Tnl-Access-Path") ?? "",
      "X-Observed-Ingress": request.headers.get("Tnl-Ingress-Id") ?? "",
      "X-Observed-To": request.headers.get("Tnl-To-Publisher-Delivery") ?? "",
      "X-Observed-From": request.headers.get("Tnl-From-Publisher-Delivery") ?? "",
      "X-Observed-Transport": request.headers.get("Tnl-To-Publisher-Ingress-Relay-Transport") ?? "",
      "X-Observed-Connector":
        request.headers.get("Tnl-To-Publisher-Connector-Relay-Transport") ?? "",
      "X-Observed-Publisher":
        request.headers.get("Tnl-To-Publisher-Relay-Publisher-Transport") ?? "",
      "X-Observed-From-Publisher":
        request.headers.get("Tnl-From-Publisher-Relay-Publisher-Transport") ?? "",
      "X-Observed-Traceparent": request.headers.get("Traceparent") ?? "",
    },
  });
};
// the first Bun publication uses the SDK's Fetch adapter; reopening also
// exercises its native Bun.serve listener overload with the same identity.
const server =
  bun && !key.value ? Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: handler }) : undefined;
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
    } else throw new Error("unknown fixture command");
  }
  releaseStream?.();
  await (closing ?? publication.close());
  await assert.rejects(publication.exportCertificate(), { code: "sdk.certificate_unavailable" });
} finally {
  input.close();
  try {
    await owner.close();
  } finally {
    await server?.stop(true);
  }
}
