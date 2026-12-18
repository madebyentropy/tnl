import assert from "node:assert/strict";
import {
  environment,
  connect,
  client as driverClient,
  type TnlClientFactory,
} from "@madebyentropy/tnl/node";
import { pg as pgAdapter } from "@madebyentropy/tnl/adapters/node-postgres";
import { postgres } from "@madebyentropy/tnl/adapters/postgres-js";
import { mysql2 } from "@madebyentropy/tnl/adapters/mysql2";
import { createInterface } from "node:readline";
import { sql as query } from "drizzle-orm";
import { drizzle as mysqlDrizzle } from "drizzle-orm/mysql2";
import { drizzle as pgDrizzle } from "drizzle-orm/node-postgres";
import { drizzle as postgresDrizzle } from "drizzle-orm/postgres-js";
import mysql from "mysql2/promise";
import pg from "pg";
import { checkPostgresORMs } from "./postgres-orm.ts";

const protocol = process.argv[2];
assert(protocol === "postgres" || protocol === "mysql");
const selectedDeployment = environment("production", {
  project: "fixture/driver-fixture",
  services: { database: { protocol } },
});
const credentials = { user: "tnl_client", password: "testpass", database: "tnl_fixture" };
const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();

type Session = { pid(): Promise<number>; release(): void };

// use the same assertions on pg, Postgres.js and mysql2. wait for the
// driver's actual idle close, not a sleep followed by a possibly racy query.
async function lifecycle(
  create: (idle: () => void) => Promise<{
    checkout(): Promise<Session>;
    queue(): Promise<unknown>;
    drain(deadline: Date, signal?: AbortSignal): Promise<void>;
  }>,
) {
  const idle = Promise.withResolvers<void>();
  const pool = await create(idle.resolve);
  const first = await pool.checkout();
  const original = await first.pid();
  first.release();
  const timeout = setTimeout(() => idle.reject(new Error("idle connection retained")), 5_000);
  try {
    await idle.promise;
  } finally {
    clearTimeout(timeout);
  }
  const held = await pool.checkout();
  const backend = await held.pid();
  assert.notEqual(backend, original);
  const queued = Promise.all(
    Array.from({ length: 3 }, () => assert.rejects(pool.queue(), { code: "sdk.client_closed" })),
  );
  const draining = pool.drain(new Date(Date.now() + 60_000));
  try {
    await queued;
    await assert.rejects(pool.checkout());
    assert.equal(await held.pid(), backend);
  } finally {
    held.release();
  }
  await draining;
  await assert.rejects(pool.checkout());

  for (const cutoff of ["deadline", "shutdown"]) {
    const closed = Promise.withResolvers<void>();
    const forced = await create(closed.resolve);
    const interrupted = await forced.checkout();
    await interrupted.pid();
    const shutdown = new AbortController();
    const deadline = new Date(cutoff === "deadline" ? 0 : Date.now() + 60_000);
    const stopped = forced.drain(deadline, shutdown.signal);
    if (cutoff === "shutdown") shutdown.abort();
    try {
      await Promise.all([closed.promise, stopped]);
      await assert.rejects(interrupted.pid());
    } finally {
      interrupted.release();
    }
  }
}

// all three drivers receive the same withdrawal through the private owner.
// a fresh getter must serve immediately, before the original transaction ends.
async function replace<Client>(get: TnlClientFactory<Client>, old: Client) {
  assert.equal(await get(), old);
  console.log("withdraw");
  assert.equal((await lines.next()).value, "next");
  const current = await get();
  assert.notEqual(current, old);
  for (const peer of await Promise.all(Array.from({ length: 8 }, () => get())))
    assert.equal(peer, current);
  return current;
}

async function exercise<Client>(
  get: TnlClientFactory<Client>,
  pid: (client: Client) => Promise<number>,
  closed: Client[],
) {
  const first = await get();
  const original = await pid(first);
  for (const client of await Promise.all(Array.from({ length: 8 }, () => get())))
    assert.equal(client, first);
  assert.equal(await pid(first), original);
  assert.equal(closed.length, 0);
  console.log("binding-a");
  assert.equal((await lines.next()).value, "next");
  const second = await get();
  assert.notEqual(second, first);
  assert.notEqual(await pid(second), original);
  assert.equal(await pid(first), original);
  assert.equal(closed.length, 0);
  console.log("binding-b");
  assert.equal((await lines.next()).value, "next");
  assert.equal(await get(), first);
  assert.equal(await pid(first), original);
  await Promise.all([get.close(), get.close()]);
  assert.equal(closed.length, 2);
  assert(closed.includes(first) && closed.includes(second));
  await get.close();
  assert.equal(closed.length, 2);
  await assert.rejects(get(), { code: "sdk.client_closed" });
  await assert.rejects(pid(first));
}

try {
  const pin = { publisher: "p-abcdefghijkl" };
  const [options, ordinary] = await Promise.all([
    connect(selectedDeployment, "database", pin),
    connect(selectedDeployment, "database"),
  ]);
  assert.notEqual(options.port, ordinary.port);
  await assert.rejects(connect(selectedDeployment, "database", { publisher: "p-abcdefghijkm" }));
  assert.equal((await connect(selectedDeployment, "database", pin)).port, options.port);
  assert.equal((await connect(selectedDeployment, "database")).port, ordinary.port);
  if (protocol === "postgres") {
    assert(!("stream" in options));
    assert.equal(options.ssl.rejectUnauthorized, true);
    await lifecycle(async (closed) => {
      const adapter = pgAdapter({ ...credentials, max: 1, idleTimeoutMillis: 100 });
      const pool = await adapter.create(options);
      pool.on("connect", (db) => db.once("end", closed));
      return {
        async checkout() {
          const db = await pool.connect();
          return {
            pid: async () => (await db.query("select pg_backend_pid() as pid")).rows[0].pid,
            release: () => db.release(),
          };
        },
        queue: () => pool.query("select 1"),
        drain: async (deadline, signal) => adapter.drain?.(pool, deadline, signal),
      };
    });
    await lifecycle(async (closed) => {
      const adapter = postgres({ ...credentials, max: 1, idle_timeout: 0.1, onclose: closed });
      const sql = await adapter.create(options);
      return {
        async checkout() {
          const db = await sql.reserve();
          return {
            pid: async () => (await db`select pg_backend_pid() as pid`)[0]?.pid,
            release: () => db.release(),
          };
        },
        queue: () => sql.reserve(),
        drain: async (deadline, signal) => adapter.drain?.(sql, deadline, signal),
      };
    });
    const client = new pg.Client({ ...options, ...credentials, connectionTimeoutMillis: 5_000 });
    try {
      await client.connect();
      const result = await client.query(
        "SELECT current_user AS username, ssl AS secure FROM pg_stat_ssl WHERE pid=pg_backend_pid()",
      );
      assert.equal(result.rows[0]?.username, credentials.user);
      assert.equal(result.rows[0]?.secure, true);
    } finally {
      await client.end();
    }
    const single = new pg.Client({
      ...options,
      ...credentials,
      ssl: { ...options.ssl, servername: `127-${options.ssl.servername}` },
      connectionTimeoutMillis: 5_000,
    });
    try {
      await single.connect();
      assert.equal(
        (await single.query("select current_user")).rows[0]?.current_user,
        credentials.user,
      );
    } finally {
      await single.end();
    }
    const create = postgres({ ...credentials, max: 1, connect_timeout: 5 });
    const sql = await create.create(options);
    try {
      const [row] = await sql.begin(
        (tx) => tx<{ answer: number }[]>`select ${41}::int + 1 as answer`,
      );
      assert.equal(row?.answer, 42);
      const [result] = await postgresDrizzle({ client: sql }).execute<{ answer: number }>(
        query`select ${41}::int + 1 as answer`,
      );
      assert.equal(result?.answer, 42);
    } finally {
      await create.close(sql);
    }
    const closed: pg.Pool[] = [];
    const adapter = pgAdapter({ ...credentials, max: 1, connectionTimeoutMillis: 5_000 });
    const get = driverClient(selectedDeployment, "database", {
      create(connection) {
        assert(!("stream" in connection));
        return adapter.create(connection);
      },
      async close(pool) {
        await adapter.close(pool);
        closed.push(pool);
      },
    });
    await checkPostgresORMs(await get(), assert);
    await exercise(
      get,
      async (pool) => {
        const db = pgDrizzle({ client: pool });
        const { rows } = await db.execute<{ answer: number }>(
          query`select ${41}::int + 1 as answer`,
        );
        assert.equal(rows[0]?.answer, 42);
        const result = await pool.query<{ pid: number; secure: boolean }>(
          "SELECT pg_backend_pid() AS pid, ssl AS secure FROM pg_stat_ssl WHERE pid=pg_backend_pid()",
        );
        assert.equal(result.rows[0]?.secure, true);
        const pid = result.rows[0]?.pid;
        assert(typeof pid === "number");
        return pid;
      },
      closed,
    );
    // withdraw on one transport with both an idle socket and a transaction.
    const pools = driverClient(
      selectedDeployment,
      "database",
      pgAdapter({
        ...credentials,
        max: 2,
        connectionTimeoutMillis: 5_000,
      }),
    );
    const old = await pools();
    const held = await old.connect();
    try {
      await held.query("BEGIN");
      await held.query("CREATE TEMP TABLE preserved AS SELECT pg_backend_pid() AS pid");
      await old.query("SELECT 1");
      assert.equal(old.idleCount, 1);
      const current = await replace(pools, old);
      assert.equal(old.ending, true);
      assert.equal(old.idleCount, 0);
      const next = await current.query<{ pid: number }>("SELECT pg_backend_pid() AS pid");
      const previous = await held.query<{ pid: number }>(
        "SELECT pid FROM preserved WHERE pid = pg_backend_pid()",
      );
      assert.equal(previous.rowCount, 1);
      assert.notEqual(previous.rows[0]?.pid, next.rows[0]?.pid);
      await held.query("COMMIT");
    } finally {
      held.release();
      await pools.close();
    }
    assert.equal(old.ended, true);
    const getSql = driverClient(
      selectedDeployment,
      "database",
      postgres({
        ...credentials,
        max: 2,
        connect_timeout: 5,
      }),
    );
    const original = await getSql();
    try {
      await original.begin(async (tx) => {
        await tx`create temp table preserved as select pg_backend_pid() as pid`;
        await original`select 1`;
        const current = await replace(getSql, original);
        await assert.rejects(async () => original`select 1`);
        const [next] = await current`select pg_backend_pid() as pid`;
        const [held] = await tx`select pid from preserved where pid = pg_backend_pid()`;
        assert(held && next);
        assert.notEqual(held.pid, next.pid);
      });
    } finally {
      await getSql.close();
    }
  } else {
    assert("stream" in options);
    const { host, port, ssl, stream } = options;
    assert.equal(ssl.rejectUnauthorized, true);
    await lifecycle(async (closed) => {
      const adapter = mysql2({ ...credentials, connectionLimit: 1, idleTimeout: 100 });
      const pool = await adapter.create({
        host,
        port,
        ssl,
        stream: () => stream().once("close", closed),
      });
      return {
        async checkout() {
          const db = await pool.getConnection();
          return {
            pid: async () =>
              (await db.query<mysql.RowDataPacket[]>("SELECT CONNECTION_ID() AS pid"))[0][0]?.pid,
            release: () => db.release(),
          };
        },
        queue: () => pool.execute("SELECT 1"),
        drain: async (deadline, signal) => adapter.drain?.(pool, deadline, signal),
      };
    });
    const client = await mysql.createConnection({
      ...credentials,
      host,
      port,
      ssl: { ...ssl },
      stream,
      connectTimeout: 5_000,
    });
    try {
      const [rows] = await client.query<mysql.RowDataPacket[]>("SELECT CURRENT_USER() AS username");
      assert(typeof rows[0]?.username === "string" && rows[0].username.startsWith("tnl_client@"));
      const [status] = await client.query<mysql.RowDataPacket[]>(
        "SHOW SESSION STATUS LIKE 'Ssl_cipher'",
      );
      assert(status[0]?.Value);
    } finally {
      await client.end();
    }
    const single = await mysql.createConnection({
      ...credentials,
      host: `127-${host}`,
      port,
      ssl: { ...ssl },
      stream,
      connectTimeout: 5_000,
    });
    try {
      const [rows] = await single.query<mysql.RowDataPacket[]>("SELECT CURRENT_USER() AS username");
      assert(rows[0]?.username.startsWith("tnl_client@"));
    } finally {
      await single.end();
    }
    const closed: mysql.Pool[] = [];
    const adapter = mysql2({ ...credentials, connectionLimit: 1, connectTimeout: 5_000 });
    const get = driverClient(selectedDeployment, "database", {
      create(connection) {
        assert("stream" in connection);
        return adapter.create(connection);
      },
      async close(pool) {
        await adapter.close(pool);
        closed.push(pool);
      },
    });
    await exercise(
      get,
      async (pool) => {
        const [result] = await mysqlDrizzle({ client: pool }).execute(
          query`select ${41} + 1 as answer`,
        );
        assert(Array.isArray(result));
        assert.equal(result[0]?.answer, 42);
        const [rows] = await pool.query<mysql.RowDataPacket[]>("SELECT CONNECTION_ID() AS pid");
        const pid: unknown = rows[0]?.pid;
        assert(typeof pid === "number");
        return pid;
      },
      closed,
    );
    const retiring = mysql2({
      ...credentials,
      connectionLimit: 2,
      connectTimeout: 5_000,
    });
    const pools = driverClient(selectedDeployment, "database", {
      ...retiring,
      create(connection) {
        assert("stream" in connection);
        return retiring.create(connection);
      },
    });
    const old = await pools();
    const held = await old.getConnection();
    try {
      await held.beginTransaction();
      await held.query("CREATE TEMPORARY TABLE preserved AS SELECT CONNECTION_ID() AS pid");
      await old.query("SELECT 1");
      const current = await replace(pools, old);
      await assert.rejects(old.query("SELECT 1"), { code: "sdk.client_closed" });
      const [next] = await current.query<mysql.RowDataPacket[]>("SELECT CONNECTION_ID() AS pid");
      const [previous] = await held.query<mysql.RowDataPacket[]>(
        "SELECT pid FROM preserved WHERE pid = CONNECTION_ID()",
      );
      assert.equal(previous.length, 1);
      assert.notEqual(previous[0]?.pid, next[0]?.pid);
      await held.commit();
    } finally {
      held.release();
      await pools.close();
    }
  }
  console.log("closed");
} finally {
  input.close();
  await selectedDeployment.close();
}
