import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { Pool } from "pg";
import * as z from "zod";
import { deployment, client, connect, TnlError } from "@madebyentropy/tnl/node";

const input = z
  .strictObject({
    directory: z.string(),
    user: z.string(),
    password: z.string(),
    database: z.string(),
  })
  .parse(JSON.parse(readFileSync(0, "utf8")));
const { services } = z
  .object({
    services: z.strictObject({
      db: z.strictObject({ protocol: z.literal("postgres") }),
      reports: z.strictObject({ protocol: z.literal("postgres") }),
    }),
  })
  .parse(
    await import(pathToFileURL(path.join(input.directory, ".tnl/generated/services.ts")).href),
  );

process.chdir(input.directory);
const explicit = deployment("local", { services });
await explicit.close();
const { environment } = z
  .object({
    environment: z.custom<(name: string) => typeof explicit>(
      (value) => typeof value === "function",
    ),
  })
  .parse(
    await import(pathToFileURL(path.join(input.directory, ".tnl/generated/environment.ts")).href),
  );
assert.throws(() => environment("missing"), TnlError);
assert.throws(() => environment("production"), TnlError);
const local = environment("local");
await assert.rejects(connect(local, "reports"), { code: "sdk.configuration_invalid" });
const database = client(local, "db", {
  create: (connection) =>
    new Pool({
      ...connection,
      user: input.user,
      password: input.password,
      database: input.database,
    }),
  close: (pool) => pool.end(),
});
try {
  const pool = await database();
  assert.equal(await database(), pool);
  const result = await pool.query<{ answer: number }>("select 42::int as answer");
  assert.equal(result.rows[0]?.answer, 42);
} finally {
  await local.close();
}
process.stdout.write("local PostgreSQL query passed\n");
