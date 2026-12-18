import assert from "node:assert/strict";
import { stdin, stdout } from "node:process";
import * as z from "zod";
import {
  control,
  createDeployment,
  deleteDeployment,
  getDeployment,
  listDeployments,
  updateDeployment,
  listIntegrationPublishers,
} from "@madebyentropy/tnl/control";

const parts: Buffer[] = [];
for await (const chunk of stdin) parts.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
const input = z
  .strictObject({
    server: z.url(),
    team_id: z.string(),
    project_key: z.string(),
    token: z.string(),
    phase: z.enum(["manage", "publishers", "revoked"]),
    integration_id: z.string(),
    publisher: z.string(),
  })
  .parse(JSON.parse(Buffer.concat(parts).toString("utf8")));
const client = control({ baseUrl: input.server, auth: input.token });
const query = { team_id: input.team_id };
const project = { project_key: input.project_key };
const options = { client, query, throwOnError: true as const };
const requestOptions = {
  ...options,
  client: control({ baseUrl: input.server }),
  headers: [["Authorization", `Bearer ${input.token}`]] satisfies [string, string][],
};
const originalRequestHeaders = structuredClone(requestOptions.headers);
const original = {
  name: "customer",
  targets: { db: { address: "customer.internal:5432", tls: { ca: "system" } } },
};
const creation = {
  ...options,
  path: project,
  headers: new Headers({
    Authorization: `Bearer ${input.token}`,
    "Idempotency-Key": "original-customer",
  }),
  body: original,
};
const integration = { integration_id: input.integration_id };

if (input.phase === "manage") {
  const inventory = await listIntegrationPublishers({
    ...requestOptions,
    path: integration,
    throwOnError: false,
  });
  assert.equal(inventory.response?.status, 401, "management key was accepted as a team session");
  const production = await getDeployment({
    ...requestOptions,
    path: { ...project, deployment: "production" },
  });
  assert.deepEqual(
    Object.keys(production.data.services),
    ["db"],
    "management read widened its service allowlist",
  );
  assert.deepEqual(
    Object.keys(production.data.targets),
    ["db"],
    "management read exposed unapproved targets",
  );
  const forbidden = await createDeployment({
    ...creation,
    headers: { "Idempotency-Key": "unapproved-web" },
    body: { name: "forbidden", targets: { web: { address: "web:3000" } } },
    throwOnError: false,
  });
  assert.equal(forbidden.response?.status, 403);
  const foreign = await listDeployments({
    ...requestOptions,
    path: project,
    query: { team_id: "tm_other" },
    throwOnError: false,
  });
  assert.equal(foreign.response?.status, 403);
  const created = await createDeployment(creation);
  const path = { ...project, deployment: created.data.id };
  const firstETag = created.response.headers.get("etag");
  assert(firstETag && /^"[0-9]+"$/.test(firstETag), "creation lost its strong ETag");
  const missing = await updateDeployment({
    ...options,
    path,
    body: { targets: { db: { address: "changed:5432" } } },
    throwOnError: false,
  });
  assert.equal(missing.response?.status, 428);
  const updated = await updateDeployment({
    ...options,
    path,
    headers: new Headers({ Authorization: `Bearer ${input.token}`, "If-Match": firstETag }),
    body: { targets: { db: { address: "changed.internal:5432", tls: { ca: "system" } } } },
  });
  assert.notEqual(updated.response.headers.get("etag"), firstETag);
  const stale = await updateDeployment({
    ...options,
    path,
    headers: [["If-Match", firstETag]],
    body: { targets: { db: { address: "stale:5432" } } },
    throwOnError: false,
  });
  assert.equal(stale.response?.status, 412);
  const recovered = await createDeployment(creation);
  assert.equal(recovered.data.id, created.data.id);
  assert.equal(recovered.data.revision, updated.data.revision);
  assert.equal(recovered.data.targets.db?.address, "changed.internal:5432");
  const changed = await createDeployment({
    ...creation,
    body: { ...original, name: "different" },
    throwOnError: false,
  });
  assert.equal(changed.response?.status, 409);
  const page = await listDeployments({
    ...requestOptions,
    path: project,
    query: { ...query, limit: 1 },
  });
  assert.equal(page.data.deployments.length, 1);
  assert(page.data.next_cursor, "filtered pagination lost its cursor");
  const next = await listDeployments({
    ...requestOptions,
    path: project,
    query: { ...query, limit: 1, after: page.data.next_cursor },
  });
  assert.equal(next.data.deployments.length, 1);
  assert.notEqual(next.data.deployments[0]?.id, page.data.deployments[0]?.id);
  const deployment = await getDeployment({ ...requestOptions, path });
  const condition = deployment.response.headers.get("etag");
  assert(condition);
  const missingDelete = await deleteDeployment({ ...requestOptions, path, throwOnError: false });
  assert.equal(missingDelete.response?.status, 428);
  const staleDelete = await deleteDeployment({
    ...requestOptions,
    path,
    headers: [...requestOptions.headers, ["If-Match", '"9007199254740993"']],
    throwOnError: false,
  });
  assert.equal(staleDelete.response?.status, 412);
  const deleteHeaders: [string, string][] = [...requestOptions.headers, ["If-Match", condition]];
  const originalDeleteHeaders = structuredClone(deleteHeaders);
  await deleteDeployment({ ...requestOptions, path, headers: deleteHeaders });
  assert.deepEqual(deleteHeaders, originalDeleteHeaders, "delete changed the caller's tuples");
  const readDeleted = await getDeployment({ ...requestOptions, path, throwOnError: false });
  assert.equal(readDeleted.response?.status, 404);
  const replay = await createDeployment({ ...creation, throwOnError: false });
  assert.equal(replay.response?.status, 409);
  const sibling = await getDeployment({
    ...requestOptions,
    path: { ...project, deployment: "production" },
  });
  assert.equal(sibling.data.targets.db?.address, "db.internal:5432");
} else if (input.phase === "publishers") {
  const listed = await listIntegrationPublishers({ ...requestOptions, path: integration });
  assert.deepEqual(listed.data.publishers, [
    { publisher: input.publisher, services: 2, connections: 0, state: "preparing" },
  ]);
} else {
  const denied = await listDeployments({ ...requestOptions, path: project, throwOnError: false });
  assert.equal(denied.response?.status, 401, "management ignored current grant revocation");
}
assert.deepEqual(
  requestOptions.headers,
  originalRequestHeaders,
  "an operation changed the caller's authorization tuples",
);
stdout.write("ok");
