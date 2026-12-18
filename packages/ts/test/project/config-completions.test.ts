import { fileURLToPath } from "node:url";
import { API } from "typescript/unstable/sync";
import { describe, expect, test } from "vitest";

const directory = fileURLToPath(new URL("../../", import.meta.url));
const filename = `${directory}tnl.config.ts`;
const project = `${directory}completions.tsconfig.json`;
const cursor = "/*cursor*/";

function completions(input: string) {
  const position = input.indexOf(cursor);
  expect(position).toBeGreaterThanOrEqual(0);
  const files = new Map([
    [filename, input.replace(cursor, "")],
    [
      project,
      JSON.stringify({
        extends: "../../tsconfig.base.json",
        compilerOptions: { noEmit: true, types: [] },
        files: [filename],
      }),
    ],
  ]);
  const api = new API({
    cwd: directory,
    fs: {
      readFile: (path) => files.get(path),
      fileExists: (path) => (files.has(path) ? true : undefined),
    },
  });
  try {
    using snapshot = api.updateSnapshot({ openProjects: [project] });
    const loaded = snapshot.getProject(project);
    if (loaded === undefined) throw new Error("completion project was not loaded");
    const result = loaded.checker.getCompletionsAtPosition(filename, position);
    // optional properties include a trailing question mark in the editor label.
    return result?.entries.map((entry) => entry.name.replace(/\?$/, "")) ?? [];
  } finally {
    api.close();
  }
}

describe.each([
  { name: "object", start: "", end: "" },
  { name: "sync factory", start: "() => (", end: ")" },
  { name: "async factory", start: "async () => (", end: ")" },
])("$name configuration completions", ({ start, end }) => {
  function configuration(target: string, other = "") {
    return `
      import { defineConfig } from "@madebyentropy/tnl/config";
      export default defineConfig(${start}{
        oauth: true,
        feedback: true,
        team: "tnl-dev",
        environments: { local: { services: { accounts: { ${target} } } } },
        webhooks: {
          "company-github": {
            service: "accounts",
            path: "/api/company/github",
            provider: "github",
            delivery: "selected",
          },
        },
        ${other}
      }${end});
    `;
  }

  test("offers target properties before typing a name", () => {
    expect(completions(configuration(`public: true, ${cursor}`))).toEqual(
      expect.arrayContaining(["http", "hostname", "access"]),
    );
  });

  test("completes a partially typed root property", () => {
    expect(completions(configuration("public: true", `insp${cursor}`))).toContain("inspection");
  });

  test("completes a partially typed target property", () => {
    expect(completions(configuration(`public: true, htt${cursor}`))).toContain("http");
  });

  test("completes a partially typed HTTP property", () => {
    expect(completions(configuration(`public: true, http: { acc${cursor} }`))).toContain("access");
  });

  test("offers nested HTTP properties", () => {
    expect(completions(configuration(`public: true, http: { ${cursor} }`))).toEqual(
      expect.arrayContaining(["access", "limits", "paths", "readiness", "open"]),
    );
  });

  test("completes target TLS properties", () => {
    expect(completions(configuration(`http: {address: 3000, tls: { host${cursor} }}`))).toContain(
      "hostname",
    );
  });

  test("completes nested request rate limits", () => {
    expect(completions(configuration(`http: { limits: { rate: { co${cursor} } } }`))).toContain(
      "count",
    );
  });

  test("suggests HTTP access modes", () => {
    expect(completions(configuration(`http: { access: "${cursor}" }`))).toEqual(
      expect.arrayContaining(["anonymous", "restricted"]),
    );
  });

  test("suggests service protocols", () => {
    const input = configuration(cursor);
    expect(completions(input)).toEqual(
      expect.arrayContaining(["http", "tcp", "postgres", "mysql", "kubernetes"]),
    );
  });

  test.each([
    { type: "address", properties: ["address", "tls"] },
    { type: "compose", properties: ["compose", "port", "project", "file"] },
    { type: "docker", properties: ["docker", "port"] },
  ])("offers $type fields before required target settings are filled in", ({ properties }) => {
    expect(completions(configuration(`http: { ${cursor} }`))).toEqual(
      expect.arrayContaining(properties),
    );
  });

  test("keeps target suggestions when another service reference is invalid", () => {
    expect(
      completions(
        configuration(`public: true, ${cursor}`, 'aliases: { review: { service: "missing" } },'),
      ),
    ).toContain("http");
  });

  test("keeps HTTP suggestions when a sibling target is invalid", () => {
    const input = configuration(`http: { acc${cursor} }`).replace(
      "services: { accounts:",
      "services: { missing: { address: 3000 }, accounts:",
    );
    expect(completions(input)).toContain("access");
  });
});

describe.each(["", "async "])("%sfactory context completions", (prefix) => {
  test("offers fields in block-bodied factory returns", () => {
    expect(
      completions(`
        import { defineConfig } from "@madebyentropy/tnl/config";
        export default defineConfig(${prefix}() => {
          return {
            environments: { local: { services: { web: { htt${cursor} } } } },
          };
        });
      `),
    ).toContain("http");
  });

  test("offers context fields while the returned config is incomplete", () => {
    expect(
      completions(`
        import { defineConfig } from "@madebyentropy/tnl/config";
        export default defineConfig(${prefix}(context) => ({
          name: context.${cursor},
          environments: { local: { services: { web: { unknownSetting: true } } } },
        }));
      `),
    ).toEqual(expect.arrayContaining(["worktree", "project", "cwd", "env"]));
  });
});
