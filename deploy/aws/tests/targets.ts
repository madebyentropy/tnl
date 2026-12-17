import { strict as assert } from "node:assert";
import { test } from "node:test";
import * as pulumi from "@pulumi/pulumi";
import { TnlIntegration } from "../pulumi";

test("resolve target grants and TCP rules without an AWS account", async () => {
  const resources: pulumi.runtime.MockResourceArgs[] = [];
  await pulumi.runtime.setMocks({
    call({ token }) {
      if (token.endsWith(":getRegion")) return { region: "us-west-2" };
      if (token.endsWith(":getCallerIdentity")) return { accountId: "123456789012" };
      throw new Error(`Unexpected provider lookup: ${token}`);
    },
    newResource(args) {
      resources.push(args);
      const state = { ...args.inputs };
      if (args.type.endsWith(":Stack"))
        state.outputs = { PublisherSecurityGroup: "sg-00112233", SetupUrl: "https://example.test" };
      return { id: args.type.endsWith(":SecurityGroup") ? "sg-aabbccdd" : args.name, state };
    },
  });
  await pulumi.runtime.runInPulumiStack(async () => {
    const base = { team: "shop", vpcId: "vpc-00112233", subnetIds: ["subnet-00112233"] };
    const db = pulumi.output(
      Promise.resolve({ id: "orders-prod", port: 5433, group: "sg-12345678" }),
    );
    const integration = new TnlIntegration("production", {
      ...base,
      allowedTargets: {
        orders: { rdsInstance: db.id, port: db.port, securityGroup: db.group },
        duplicate: { rdsInstance: db.id },
        users: { rdsCluster: "users-prod", port: 3306, createSecurityGroup: true },
        cluster: { eks: "shop" },
        cache: { securityGroup: "sg-11223344", port: 6379 },
      },
    });
    const empty = new TnlIntegration("empty", base);
    return { groups: integration.targetSecurityGroupIds, setup: empty.setupUrl };
  });
  // the stack outputs don't depend on the two rule resources. join their RPCs too.
  await pulumi.runtime.disconnect();
  const resource = (type: string, name: string) => {
    const matches = resources.filter((r) => r.name === name && r.type.endsWith(`:${type}`));
    assert.equal(matches.length, 1, `${type} ${name}`);
    return matches[0]?.inputs;
  };
  const { parameters } = resource("Stack", "production");
  assert.equal(parameters.RdsInstances, "arn:aws:rds:us-west-2:123456789012:db:orders-prod");
  assert.equal(parameters.RdsClusters, "arn:aws:rds:us-west-2:123456789012:cluster:users-prod");
  assert.equal(parameters.EksClusters, "arn:aws:eks:us-west-2:123456789012:cluster/shop");
  for (const key of ["RdsInstances", "RdsClusters", "EksClusters"])
    assert.equal(resource("Stack", "empty").parameters[key], "");
  assert.equal(resources.filter((r) => r.type.endsWith(":SecurityGroup")).length, 1);
  for (const [name, group, port] of [
    ["orders", "sg-12345678", 5433],
    ["users", "sg-aabbccdd", 3306],
    ["cache", "sg-11223344", 6379],
  ]) {
    const ingress = resource("SecurityGroupIngressRule", `production-${name}`);
    const egress = resource("SecurityGroupEgressRule", `production-${name}`);
    assert.equal(ingress.securityGroupId, group);
    assert.equal(ingress.referencedSecurityGroupId, "sg-00112233");
    assert.equal(egress.securityGroupId, "sg-00112233");
    assert.equal(egress.referencedSecurityGroupId, group);
    for (const rule of [ingress, egress]) {
      assert.equal(rule.ipProtocol, "tcp");
      assert.equal(rule.fromPort, port);
      assert.equal(rule.toPort, port);
    }
  }
  assert.equal(resources.filter((r) => r.type.endsWith("Rule")).length, 6);
});
