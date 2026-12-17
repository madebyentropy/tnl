/// <reference types="bun" />

// real SDK subprocess; control authority and native registration are not mocked.
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { environment, publish, publisher, tnl, TnlError } from "@madebyentropy/tnl/node";
import { publish as publishBun } from "@madebyentropy/tnl/bun";

assert.equal("open" in tnl, false);
const local = environment("local", { services: {} });
const variant = process.argv[2];
const project = process.argv[3];
assert.ok(project);
if (variant === "lost-reply") {
  await assert.rejects(
    publish(local, () => new Response("SDK publication"), { access: "anonymous" }),
    (error: unknown) => error instanceof TnlError && error.code === "sdk.dev_unavailable",
  );
  await local.close();
  console.log(JSON.stringify({ recovered: true }));
} else {
  let node: Server | undefined;
  let bun: Bun.Server<undefined> | undefined;
  if (variant === "bun" || variant === "bun-private") {
    bun = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: () => new Response("SDK publication"),
    });
  } else if (variant !== "fetch" && variant !== "fetch-lost-unregister") {
    const server = createServer((_request, response) => response.end("SDK publication"));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    node = server;
  }
  const server = node ?? (() => new Response("SDK publication"));
  const temporary = {
    access: "anonymous",
    limits: { requests: 10, concurrency: 2, rate: { requests: 100, per: "1s" } },
  } as const;
  const named = variant?.endsWith("-private")
    ? "private"
    : variant === "node-restricted"
      ? "restricted"
      : variant === "node" || variant === "node-restart"
        ? "web"
        : undefined;
  const owner = named && (await publisher({ project, environment: "production" }));
  const publication =
    owner && named
      ? bun === undefined
        ? await publish(owner, named, server)
        : await publishBun(owner, named, bun)
      : bun === undefined
        ? await publish(local, server, temporary)
        : await publishBun(local, bun, temporary);
  if (variant?.endsWith("-private")) assert.equal("url" in publication, false);
  console.log(JSON.stringify({ url: publication.url }));
  await new Promise((resolve) => process.stdin.once("data", resolve));
  await publication.close();
  await owner?.close();
  await local.close();
  if (bun !== undefined) {
    assert.equal(await (await fetch(bun.url)).text(), "SDK publication");
    await bun.stop(true);
  } else if (node !== undefined) {
    const server = node;
    assert.equal(server.listening, true);
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
