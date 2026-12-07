import { join } from "node:path";
import { Ajv2020 } from "ajv/dist/2020.js";
import { expect, test } from "vitest";
import { contracts, operationInventory, record, repositoryGraph, root } from "./api-contracts.ts";

test("every published API documents its navigation, operations, schemas, and fields", async () => {
  const graph = await repositoryGraph();
  for (const [owner, entry] of Object.entries(contracts)) {
    const document = graph.bundle(owner);
    const source = join(root, entry);
    const text = (value: unknown, location: string) =>
      expect(value, `${owner}: ${location}`).toEqual(expect.stringMatching(/\S/));
    text(record(document.info).description, "info.description");
    const tags = document.tags as { name: string; description: string; "x-displayName": string }[];
    expect(tags.length, owner).toBeGreaterThan(0);
    for (const tag of tags) {
      text(tag.description, `tag ${tag.name}`);
      text(tag["x-displayName"], `tag ${tag.name} display name`);
    }
    const visited = new WeakSet<object>();
    for (const { method, path } of operationInventory(document)) {
      const operation = record(record(record(document.paths)[path])[method]);
      text(operation.summary, `${method} ${path} summary`);
      text(operation.description, `${method} ${path} description`);
      expect(operation.summary, `${method} ${path}`).not.toMatch(/\n/);
      expect(operation.tags, `${method} ${path}`).toHaveLength(1);
      expect(tags.map((tag) => tag.name)).toContain((operation.tags as string[])[0]);
      const pointer = `/paths/${path.replaceAll("~", "~0").replaceAll("/", "~1")}`;
      for (const location of [pointer, `${pointer}/${method}`]) {
        const node = record(graph.parser.$refs.get(`${source}#${location}`));
        if (Array.isArray(node.parameters)) {
          node.parameters.forEach((_, index) => {
            const parameter = record(
              graph.parser.$refs.get(`${source}#${location}/parameters/${index}`),
            );
            text(parameter.description, `${location}/parameters/${index}`);
          });
        }
      }
      function content(location: string): void {
        const node = record(graph.parser.$refs.get(`${source}#${location}`));
        for (const [media, value] of Object.entries(record(node.content ?? {}))) {
          if (record(value).schema !== undefined)
            schema(
              `${location}/content/${media.replaceAll("~", "~0").replaceAll("/", "~1")}/schema`,
              false,
            );
        }
        for (const name of Object.keys(record(node.headers ?? {}))) {
          const header = record(graph.parser.$refs.get(`${source}#${location}/headers/${name}`));
          text(header.description, `${location}/headers/${name}`);
        }
      }
      if (operation.requestBody !== undefined) content(`${pointer}/${method}/requestBody`);
      for (const status of Object.keys(record(operation.responses)))
        content(`${pointer}/${method}/responses/${status}`);
    }

    function schema(pointer: string, described: boolean): void {
      const value: unknown = graph.parser.$refs.get(`${source}#${pointer}`);
      if (typeof value === "boolean") return;
      const node = record(value);
      if (described) text(node.description, `${pointer}/description`);
      if (visited.has(node)) return;
      visited.add(node);
      for (const name of Object.keys(record(node.properties ?? {}))) {
        schema(`${pointer}/properties/${name.replaceAll("~", "~0").replaceAll("/", "~1")}`, true);
      }
      if (node.items !== undefined) schema(`${pointer}/items`, false);
      if (typeof node.additionalProperties === "object")
        schema(`${pointer}/additionalProperties`, false);
      for (const keyword of ["allOf", "anyOf", "oneOf"]) {
        const variants = node[keyword];
        if (Array.isArray(variants))
          variants.forEach((_, index) => schema(`${pointer}/${keyword}/${index}`, false));
      }
    }
    for (const name of Object.keys(record(record(document.components).schemas))) {
      schema(`/components/schemas/${name}`, true);
    }
    for (const name of Object.keys(record(record(document.components).parameters ?? {}))) {
      const parameter = record(graph.parser.$refs.get(`${source}#/components/parameters/${name}`));
      text(parameter.description, `parameter ${name}`);
    }
    for (const [name, scheme] of Object.entries(
      record(record(document.components).securitySchemes ?? {}),
    )) {
      text(record(scheme).description, `security scheme ${name}`);
    }
  }
});

test("authored schema examples satisfy the published contracts", async () => {
  const graph = await repositoryGraph();
  const validator = new Ajv2020({ strict: false, validateFormats: false });
  const documents = Object.fromEntries(
    Object.keys(contracts).map((owner) => [owner, graph.bundle(owner)]),
  );
  for (const [owner, document] of Object.entries(documents))
    validator.addSchema(document, `https://contracts.example/${owner}.yaml`);
  let examples = 0;
  for (const [owner, document] of Object.entries(documents)) {
    function visit(value: unknown, pointer: string): void {
      if (Array.isArray(value)) {
        value.forEach((child, index) => visit(child, `${pointer}/${index}`));
      } else if (value !== null && typeof value === "object") {
        const node = record(value);
        // examples on a schema are data, not more schema nodes to traverse.
        const samples = Array.isArray(node.examples)
          ? node.examples
          : node.example !== undefined
            ? [node.example]
            : [];
        if (samples.length && (node.type !== undefined || node.$ref !== undefined)) {
          const validate = validator.compile({
            $ref: `https://contracts.example/${owner}.yaml#${pointer}`,
          });
          for (const example of samples) {
            expect(
              validate(example),
              `${owner}${pointer}: ${JSON.stringify(validate.errors)}`,
            ).toBe(true);
            examples++;
          }
        }
        for (const [key, child] of Object.entries(node)) {
          if (key !== "examples" && key !== "example")
            visit(child, `${pointer}/${key.replaceAll("~", "~0").replaceAll("/", "~1")}`);
        }
      }
    }
    visit(document, "");
  }
  expect(examples).toBeGreaterThan(0);
});
