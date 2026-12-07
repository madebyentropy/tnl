import { deployment, connect, tnl, type TnlConnectionRegistry } from "@madebyentropy/tnl/node";
import { assert, assertType, expectTypeOf, test } from "vitest";
import type { IngressMeasurement } from "@madebyentropy/tnl";
import { tnl as browser } from "@madebyentropy/tnl/browser";
import { tnl as cloudflare } from "@madebyentropy/tnl/cloudflare";
// @ts-expect-error there is no separate server entrypoint.
import type * as RemovedServer from "@madebyentropy/tnl/server";

declare const database: TnlConnectionRegistry["postgres"];
declare const mysql: TnlConnectionRegistry["mysql"];

test("ingress has one result shape in every runtime", () => {
  expectTypeOf(browser.ingress).toEqualTypeOf(tnl.ingress);
  expectTypeOf(cloudflare.ingress).toEqualTypeOf(tnl.ingress);
  expectTypeOf<Awaited<ReturnType<typeof tnl.ingress>>>().toEqualTypeOf<IngressMeasurement>();
});

test("SQL settings compose with application-owned credentials in real drivers", () => {
  const credentials = { user: "app", database: "app", password: "application-owned" };
  assertType<import("pg").PoolConfig>({ ...database, ...credentials });
  assertType<import("drizzle-kit").Config>({
    dialect: "postgresql",
    dbCredentials: { ...database, ...credentials },
  });
  assertType<import("postgres").Options<{}>>({
    ...database,
    ...credentials,
    max: 5,
    prepare: false,
  });
  assertType<import("mysql2").ConnectionOptions>({ ...mysql, ...credentials });
});

test("connections require declared service facts", () => {
  expectTypeOf(tnl.port).toEqualTypeOf<number>();
  expectTypeOf(tnl.dev).toEqualTypeOf<boolean>();
  const selectedDeployment = deployment("production", {
    project: "team/project",
    token: "private",
  });
  // @ts-expect-error service names must come from portable service facts.
  connect(selectedDeployment, "any-service");
});

test("ungenerated metadata stays readonly, optional, and browser-safe", () => {
  const service = tnl.services.anyService;
  // @ts-expect-error ungenerated metadata is read-only too.
  tnl.services.anyService = undefined;
  assert(service !== undefined);
  expectTypeOf(service.hostname).toEqualTypeOf<string>();
  expectTypeOf(service.port).toEqualTypeOf<number>();
  expectTypeOf(service.public).toEqualTypeOf<boolean>();
  // @ts-expect-error browser-safe metadata never contains native TLS keys.
  void service.ssl;
  assert(service.protocol === "http" || service.protocol === "kubernetes");
  expectTypeOf(service.url).toEqualTypeOf<`https://${string}`>();
  expectTypeOf<typeof RemovedServer>().toBeAny();
});
