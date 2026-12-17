import {
  environment,
  publish,
  publisher as browserPublisher,
  response,
  type Publication,
} from "@madebyentropy/tnl/browser";
import {
  publisher,
  publish as publishWorker,
  type WorkerPublication,
} from "@madebyentropy/tnl/cloudflare";
import { expectTypeOf, test } from "vitest";

test("browser publication requires an authorized publisher and a named app", async () => {
  const connector = environment("production", {
    project: "acme/shop",
    token: "private",
    services: { web: { protocol: "http" }, database: { protocol: "postgres" } },
  });
  const handler = (request: Request) => response(request.url);
  const owner = await browserPublisher({
    project: "acme/shop",
    environment: "production",
    controlUrl: "https://control.example.test",
    reference: `setup_${"A".repeat(22)}`,
    authorize: async () => "evidence",
  });
  expectTypeOf(await publish(owner, "web", handler)).toEqualTypeOf<Publication>();
  // @ts-expect-error a declared HTTP connector cannot publish.
  publish(connector, "web", handler);
  // @ts-expect-error a connector cannot allocate a temporary URL.
  publish(connector, handler);
  // @ts-expect-error a paired publisher needs a named app.
  publish(owner, handler);
  // @ts-expect-error a named app retains its saved policy.
  publish(owner, "web", handler, { access: "anonymous" });
  await owner.close();
  await connector.close();
});

test("worker publication selects a named target without a custom runtime factory", async () => {
  const owner = await publisher({ exports: {} });
  // @ts-expect-error requests cannot supply credentials to the durable object.
  publisher({ exports: {} }, { enrollment: () => "enrollment" });
  expectTypeOf(await publishWorker(owner, "web")).toEqualTypeOf<WorkerPublication>();
  expectTypeOf(
    await publishWorker(owner, "admin", { entrypoint: "Admin" }),
  ).toEqualTypeOf<WorkerPublication>();
  // @ts-expect-error a worker publication selects a durable target, not a callback.
  publishWorker(owner, "web", () => new Response());
  // @ts-expect-error select exactly one target.
  publishWorker(owner, "web", { entrypoint: "Admin", binding: "API" });
  expectTypeOf(response("body")).toEqualTypeOf<Response>();
});
