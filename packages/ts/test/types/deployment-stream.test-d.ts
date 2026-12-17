import { deployment, connect, client, type Deployment } from "@madebyentropy/tnl/browser";
import {
  type TnlConnectionRegistry,
  type TnlStream,
  type TnlStreamConnectionRegistry,
} from "@madebyentropy/tnl";
import { assertType, expectTypeOf, test } from "vitest";
import { ioredis } from "@madebyentropy/tnl/adapters/ioredis";
import { mysql2 } from "@madebyentropy/tnl/adapters/mysql2";
import { pg } from "@madebyentropy/tnl/adapters/node-postgres";
import { postgres } from "@madebyentropy/tnl/adapters/postgres-js";

test("portable connections preserve logical names without claiming native driver settings", async () => {
  const remote = deployment("production", {
    project: "acme/shop",
    token: "private",
    services: {
      web: { protocol: "http" },
      db: { protocol: "postgres" },
      mysql: { protocol: "mysql" },
      cache: { protocol: "tcp" },
      cluster: { protocol: "kubernetes" },
    },
  });
  assertType<
    Deployment<
      {
        web: { protocol: "http" };
        db: { protocol: "postgres" };
        mysql: { protocol: "mysql" };
        cache: { protocol: "tcp" };
        cluster: { protocol: "kubernetes" };
      },
      TnlStreamConnectionRegistry
    >
  >(remote);
  const db = await connect(remote, "db", { publisher: "p-abcdefghijkl" });
  assertType<TnlStreamConnectionRegistry["postgres"]>(db);
  assertType<TnlStream>(await db.open());
  client(remote, "db", pg({}));
  client(remote, "db", postgres({}));
  client(remote, "cache", ioredis());
  // @ts-expect-error mysql2 needs native sockets, even for a MySQL service.
  client(remote, "mysql", mysql2({}));
  // @ts-expect-error a TCP stream does not speak PostgreSQL.
  client(remote, "cache", pg({}));
  // @ts-expect-error PostgreSQL streams cannot be used as Redis sessions.
  client(remote, "db", ioredis());
  // @ts-expect-error portable settings are not native pg loopback options.
  assertType<TnlConnectionRegistry["postgres"]>(db);
  // @ts-expect-error no fake local port exists in a browser or worker.
  void db.port;
  const mysql = await connect(remote, "mysql");
  expectTypeOf((await mysql.open()).startTls).toEqualTypeOf<() => Promise<void>>();
  const web = await connect(remote, "web");
  assertType<TnlStreamConnectionRegistry["http"]>(web);
  const cluster = await connect(remote, "cluster");
  assertType<TnlStreamConnectionRegistry["kubernetes"]>(cluster);
  // @ts-expect-error portable Kubernetes clients use Fetch, not a file on disk.
  void cluster.kubeconfig;
  client(remote, "cache", {
    create: (connection) => connection.open(),
    close: (stream) => stream.close(),
  });
  // @ts-expect-error logical names remain checked in the browser entry.
  connect(remote, "missing");
  await remote.close();
});

test("portable workloads use an explicit assertion in place of a token", async () => {
  const options = {
    project: "acme/shop",
    services: { web: { protocol: "http" } } as const,
  };
  const remote = deployment("production", {
    ...options,
    workload: {
      name: "reader",
      sourceFingerprint: "fingerprint",
      assertion: async (signal) => {
        assertType<AbortSignal>(signal);
        return "assertion";
      },
    },
  });
  assertType<TnlStreamConnectionRegistry["http"]>(await connect(remote, "web"));
  // @ts-expect-error a portable workload cannot use a deployment token.
  deployment("production", {
    ...options,
    token: "private",
    workload: { name: "reader", sourceFingerprint: "fingerprint", assertion: () => "assertion" },
  });
});
