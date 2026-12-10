import { expect, it } from "vitest";
import { readFile } from "node:fs/promises";
import { transform } from "esbuild";
import { fleet } from "../src/fleet.ts";
import { hostOrigin } from "../src/peers/host.ts";
import config from "../tnl.config.ts";

it("persists invocation logs and fetch traces without head-sampling the qualification", async () => {
  const source = await readFile(new URL("../wrangler.jsonc", import.meta.url), "utf8");
  const { code } = await transform(`export default ${source}`, {
    loader: "js",
    format: "esm",
    sourcefile: "wrangler.jsonc",
  });
  const settings: unknown = (
    await import(`data:text/javascript;base64,${Buffer.from(code).toString("base64")}`)
  ).default;
  expect(settings).toMatchObject({
    upload_source_maps: true,
    observability: {
      redact_query_string: true,
      logs: { enabled: true, head_sampling_rate: 1, invocation_logs: true, persist: true },
      traces: { enabled: true, head_sampling_rate: 1, persist: true },
    },
  });
});

it("uses only the production deployment and its exact donors", () => {
  expect(Object.keys(config.deployments)).toEqual(["prod"]);
  const deployment = config.deployments.prod;
  const service = deployment.targets.production;
  const parent = fleet.parent;
  expect(parent).toBe(`prod.${deployment.domain}`);
  expect(service.publisherAliasParent).toBe(parent);
  expect(service.certificateScope).toBe(parent);
  expect(service.hostname).toBe(`site.${parent}`);
  const donor = `https://p-${"a".repeat(26)}.`;
  expect(hostOrigin(donor + parent, parent)).toBe(true);
  expect(hostOrigin(donor + "other.hosts.example.test", parent)).toBe(false);
});
