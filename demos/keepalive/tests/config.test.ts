import { expect, it } from "vitest";
import { fleet } from "../src/fleet.ts";
import { hostOrigin } from "../src/peers/host.ts";
import config from "../tnl.config.ts";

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
