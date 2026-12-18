import {
  deployment,
  connect,
  client,
  type LocalConnectionRegistry,
  type LocalPostgresConnection,
} from "@madebyentropy/tnl/node";
import { assertType, expectTypeOf, test } from "vitest";
import type { PoolConfig } from "pg";
import { pg } from "@madebyentropy/tnl/adapters/node-postgres";
import { postgres } from "@madebyentropy/tnl/adapters/postgres-js";
import { mysql2 } from "@madebyentropy/tnl/adapters/mysql2";
import { ioredis } from "@madebyentropy/tnl/adapters/ioredis";

const services = Object.freeze({
  db: Object.freeze({ protocol: "postgres" as const }),
  app: Object.freeze({ protocol: "http" as const }),
  mysql: Object.freeze({ protocol: "mysql" as const }),
  cache: Object.freeze({ protocol: "tcp" as const }),
  cluster: Object.freeze({ protocol: "kubernetes" as const }),
});

test("local service names and protocol-specific driver settings are inferred", async () => {
  const local = deployment("local", { services });
  const database = await connect(local, "db");
  assertType<PoolConfig>({ ...database, user: "local", database: "orders" });
  expectTypeOf(database).toEqualTypeOf<LocalPostgresConnection>();
  client(local, "db", { create: (connection) => ({ port: connection.port }), close: () => {} });
  expectTypeOf(await connect(local, "app")).toEqualTypeOf<LocalConnectionRegistry["http"]>();
  expectTypeOf(await connect(local, "mysql")).toEqualTypeOf<LocalConnectionRegistry["mysql"]>();
  expectTypeOf(await connect(local, "cache")).toEqualTypeOf<LocalConnectionRegistry["tcp"]>();
  expectTypeOf(await connect(local, "cluster")).toEqualTypeOf<
    LocalConnectionRegistry["kubernetes"]
  >();
  client(local, "app", { create: ({ fetch }) => fetch, close: () => {} });
  // @ts-expect-error generated service names are exact.
  await connect(local, "missing");
  const remote = deployment("production", { project: "acme/shop", token: "private", services });
  expectTypeOf(await client(local, "db", pg({}))()).toEqualTypeOf<import("pg").Pool>();
  expectTypeOf(await client(local, "db", postgres({}))()).toEqualTypeOf<import("postgres").Sql>();
  expectTypeOf(await client(local, "mysql", mysql2({}))()).toEqualTypeOf<
    import("mysql2/promise").Pool
  >();
  expectTypeOf(await client(remote, "mysql", mysql2({}))()).toEqualTypeOf<
    import("mysql2/promise").Pool
  >();
  expectTypeOf(await client(local, "cache", ioredis())()).toEqualTypeOf<import("ioredis").Redis>();
  // @ts-expect-error mysql2 must have a MySQL socket, even on loopback.
  client(local, "db", mysql2({}));
  // @ts-expect-error the selected service owns TLS.
  mysql2({ ssl: "Amazon RDS" });
  assertType<string>((await connect(remote, "app")).url);
  await local.close();
});
