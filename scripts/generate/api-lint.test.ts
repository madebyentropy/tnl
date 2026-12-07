import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test } from "vitest";
import { ContractGraph, repositoryGraph } from "./api-contracts.ts";
import { lintContracts } from "./api-lint.ts";

const directories: string[] = [];
afterEach(async () => {
  await Promise.all(
    directories.splice(0).map((path) => rm(path, { recursive: true, force: true })),
  );
});

async function check(changes: Record<string, unknown>) {
  const directory = await mkdtemp(join(tmpdir(), "tnl-openapi-lint-"));
  directories.push(directory);
  const file = join(directory, "openapi.yaml");
  await writeFile(
    file,
    JSON.stringify({
      openapi: "3.1.0",
      info: { title: "fixture", version: "1" },
      security: [],
      tags: [{ name: "items" }],
      paths: {
        "/items": {
          get: {
            operationId: "listItems",
            tags: ["items"],
            responses: { "200": { description: "Items" } },
          },
        },
      },
      components: {},
      ...changes,
    }),
  );
  return lintContracts(await new ContractGraph({ fixture: file }).load());
}

test("all repository contracts pass standards validation and lint", async () => {
  expect(await lintContracts(await repositoryGraph())).toEqual([]);
});

test("rejects stray schema fields that permissive JSON Schema validation ignores", async () => {
  const problems = await check({
    components: {
      schemas: {
        Lifetime: { type: "integer", description: "Seconds", "at most 30 days": null },
      },
    },
  });
  expect(problems).toContainEqual(
    expect.objectContaining({
      ruleId: "struct",
      message: expect.stringContaining("at most 30 days"),
    }),
  );
});

test("requires path placeholders to have matching required parameters", async () => {
  const problems = await check({
    paths: {
      "/items/{item_id}": {
        get: {
          operationId: "getItem",
          tags: ["items"],
          parameters: [{ name: "id", in: "path", required: false, schema: { type: "string" } }],
          responses: { "200": { description: "Item" } },
        },
      },
    },
  });
  expect(problems).toContainEqual(expect.objectContaining({ ruleId: "path-parameters-defined" }));
});

test("rejects enum values with a different type", async () => {
  const problems = await check({
    components: { schemas: { Mode: { type: "string", enum: ["ready", 1] } } },
  });
  expect(problems).toContainEqual(expect.objectContaining({ ruleId: "no-enum-type-mismatch" }));
});

test("uses the document's declared OpenAPI version", async () => {
  const schema = { type: "string", examples: ["ready"] };
  expect(await check({ components: { schemas: { Mode: schema } } })).toEqual([]);
  const problems = await check({
    openapi: "3.0.3",
    components: { schemas: { Mode: schema } },
  });
  expect(problems).toContainEqual(expect.objectContaining({ ruleId: "struct" }));
});

test("accepts conditional requirements on properties declared by the enclosing schema", async () => {
  expect(
    await check({
      components: {
        schemas: {
          Owner: {
            type: "object",
            properties: { team_id: { type: "string" }, guest_id: { type: "string" } },
            not: { required: ["team_id", "guest_id"] },
            if: { required: ["team_id"] },
            // oxlint-disable-next-line unicorn/no-thenable -- schema keyword, not a promise
            then: { not: { required: ["guest_id"] } },
          },
        },
      },
    }),
  ).toEqual([]);
});

test("rejects external discriminator mappings without contacting their server", async () => {
  let requests = 0;
  const server = createServer((_request, response) => {
    requests++;
    response.end("{}");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("expected a TCP listener");
    const problems = await check({
      components: {
        schemas: {
          Item: {
            type: "object",
            discriminator: {
              propertyName: "kind",
              mapping: { item: `http://127.0.0.1:${address.port}/external.yaml#/Item` },
            },
          },
        },
      },
    });
    expect(problems).toContainEqual(expect.objectContaining({ ruleId: "no-unresolved-refs" }));
    expect(requests).toBe(0);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
});
