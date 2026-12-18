import { environment, publish, tnl, type Publication } from "@madebyentropy/tnl/node";
import { assertType, test } from "vitest";

test("only local environments publish directly", () => {
  const services = { web: { protocol: "http" }, db: { protocol: "postgres" } } as const;
  const local = environment("local", { services });
  const production = environment("production", { project: "shop/checkout", services });
  const handler = () => new Response("app");
  assertType<Promise<Publication>>(publish(local, "web", handler));
  assertType<Promise<Publication>>(publish(local, handler, { access: { ip: ["127.0.0.1"] } }));
  // @ts-expect-error a remote app needs a paired publisher.
  void publish(production, "web", handler);
  // @ts-expect-error a remote connection cannot allocate temporary URLs.
  void publish(production, handler);
  void tnl.prepare({ service: "web", directory: "/project", stateDir: "/private/client" });
  // @ts-expect-error the unscoped publication surface was removed.
  void tnl.open(handler);
  // @ts-expect-error only HTTP services can be published.
  void publish(local, "db", handler);
  // @ts-expect-error named publication uses saved visitor policy.
  void publish(local, "web", handler, { access: "anonymous" });
  // @ts-expect-error temporary publication uses the developer's sign-in.
  void publish(local, handler, { token: "other" });
  // @ts-expect-error the working directory is captured by the environment.
  void publish(local, handler, { directory: "/other" });
  // @ts-expect-error publication identities are not per-call options.
  void publish(local, handler, { publisherCredentialFile: "/private/file" });
  void publish(environment("local", { project: "shop/checkout" }), "web", handler);
});
