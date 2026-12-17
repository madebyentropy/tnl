import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export interface Compute {
  minTasks?: pulumi.Input<number>;
  maxTasks?: pulumi.Input<number>;
  drainTimeout?: pulumi.Input<string>;
}

type Id = pulumi.Input<string>;
type Discovery =
  | { rdsInstance: Id; rdsCluster?: never; eks?: never }
  | { rdsInstance?: never; rdsCluster: Id; eks?: never }
  | { rdsInstance?: never; rdsCluster?: never; eks: Id };

type NetworkRule = { port: pulumi.Input<number> } & (
  | { securityGroup: Id; createSecurityGroup?: never }
  | { securityGroup?: never; createSecurityGroup: true }
);

/** omit the group for externally managed networking. manual targets only need a rule. */
export type AllowedTarget =
  | (Discovery & { port?: never; securityGroup?: never; createSecurityGroup?: never })
  | ((Discovery | { rdsInstance?: never; rdsCluster?: never; eks?: never }) & NetworkRule);

export interface IntegrationArgs {
  team: pulumi.Input<string>;
  server?: pulumi.Input<string>;
  vpcId: pulumi.Input<string>;
  subnetIds: pulumi.Input<pulumi.Input<string>[]>;
  securityGroupIds?: pulumi.Input<pulumi.Input<string>[]>;
  allowedTargets?: Record<string, AllowedTarget>;
  compute?: Compute;
  publicEgress?: pulumi.Input<boolean>;
  // supply only when the generated stack has no pinned builds.
  artifacts?: {
    bucket: pulumi.Input<string>;
    pairingDigest: pulumi.Input<string>;
    launcherDigest?: pulumi.Input<string>;
    controlRole?: pulumi.Input<string>;
    repository?: pulumi.Input<string>;
    repositoryAccount?: pulumi.Input<string>;
    imageDigest: pulumi.Input<string>;
  };
}

function discoveryParameters(
  parent: pulumi.Resource,
  targets: Record<string, AllowedTarget>,
): Record<string, Id> {
  const entries = Object.entries(targets).sort(([a], [b]) => a.localeCompare(b));
  const instances: Id[] = [];
  const clusters: Id[] = [];
  const eks: Id[] = [];
  for (const [key, t] of entries) {
    const selectors = [t.rdsInstance, t.rdsCluster, t.eks].filter((v) => v !== undefined);
    const groups = Number(t.securityGroup !== undefined) + Number(t.createSecurityGroup === true);
    if (
      !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(key) ||
      selectors.length > 1 ||
      groups !== Number(t.port !== undefined) ||
      (!selectors.length && !groups)
    )
      throw new Error(`Invalid allowedTargets entry: ${key}`);
    if (t.rdsInstance !== undefined) instances.push(t.rdsInstance);
    if (t.rdsCluster !== undefined) clusters.push(t.rdsCluster);
    if (t.eks !== undefined) eks.push(t.eks);
  }
  // explicitly clear all three parameters when the last grant is removed.
  if (!instances.length && !clusters.length && !eks.length)
    return { RdsInstances: "", RdsClusters: "", EksClusters: "" };
  const region = aws.getRegionOutput({}, { parent }).region;
  const account = aws.getCallerIdentityOutput({}, { parent }).accountId;
  const arns = (ids: Id[], type: string, resource: string) =>
    pulumi.all([region, account, ...ids]).apply(([region, account, ...names]) => {
      const pattern = type === "eks" ? /^[A-Za-z][A-Za-z0-9_-]{0,99}$/ : /^[a-z][a-z0-9-]{0,62}$/;
      if (names.some((name) => !pattern.test(name)))
        throw new Error(`Use an exact ${type} resource name in allowedTargets`);
      return [...new Set(names)]
        .map((name) => `arn:aws:${type}:${region}:${account}:${resource}${name}`)
        .join(",");
    });
  return {
    RdsInstances: arns(instances, "rds", "db:"),
    RdsClusters: arns(clusters, "rds", "cluster:"),
    EksClusters: arns(eks, "eks", "cluster/"),
  };
}

function seconds(duration: string): string {
  const match = /^([1-9]\d*)(s|m|h)$/.exec(duration);
  if (!match) throw new Error("Use a duration like 60s, 5m or 1h");
  const value = Number(match[1]) * (match[2] === "h" ? 3600 : match[2] === "m" ? 60 : 1);
  if (value < 60 || value > 3600) throw new Error("Use a duration between 1m and 1h");
  return String(value);
}

export class TnlIntegration extends pulumi.ComponentResource {
  readonly setupUrl: pulumi.Output<string>;
  readonly securityGroupId: pulumi.Output<string>;
  readonly targetSecurityGroupIds: Record<string, pulumi.Output<string>> = {};

  constructor(name: string, args: IntegrationArgs, opts?: pulumi.ComponentResourceOptions) {
    super("tnl:aws:Integration", name, {}, opts);
    const { minTasks = 1, maxTasks = 2, drainTimeout = "1h" } = args.compute ?? {};
    const bounds = pulumi.all([minTasks, maxTasks]).apply(([min, max]) => {
      if (!Number.isInteger(min) || !Number.isInteger(max) || min < 0 || max < 1 || max < min)
        throw new Error("Use whole task counts with 0 <= minTasks <= maxTasks and maxTasks >= 1");
      return { min: String(min), max: String(max) };
    });
    const parameters: Record<string, pulumi.Input<string>> = {
      ...discoveryParameters(this, args.allowedTargets ?? {}),
      Integration: name,
      Team: args.team,
      Vpc: args.vpcId,
      Subnets: pulumi.output(args.subnetIds).apply((ids) => ids.join(",")),
      SecurityGroups: pulumi.output(args.securityGroupIds ?? []).apply((ids) => ids.join(",")),
      MinTasks: bounds.min,
      MaxTasks: bounds.max,
      DrainSeconds: pulumi.output(drainTimeout).apply(seconds),
      PublicEgress: pulumi
        .output(args.publicEgress ?? false)
        .apply((enabled) => (enabled ? "ServiceManaged" : "None")),
    };
    if (args.server) parameters.ControlUrl = args.server;
    if (args.artifacts) {
      const { bucket, ...pins } = args.artifacts;
      parameters.Artifacts = bucket;
      for (const [key, value] of Object.entries(pins)) {
        if (value) parameters[key.charAt(0).toUpperCase() + key.slice(1)] = value;
      }
    }
    const stack = new aws.cloudformation.Stack(
      name,
      {
        templateBody: readFileSync(join(__dirname, "stack.yaml"), "utf8"),
        capabilities: ["CAPABILITY_IAM"],
        parameters,
      },
      { parent: this },
    );
    const output = (key: string) =>
      stack.outputs.apply((outputs) => {
        const value = outputs[key];
        if (!value) throw new Error(`Missing tnl stack output: ${key}`);
        return value;
      });
    this.setupUrl = output("SetupUrl");
    this.securityGroupId = output("PublisherSecurityGroup");
    // the key, not an eventual database or group ID, names each rule.
    for (const [key, target] of Object.entries(args.allowedTargets ?? {})) {
      if (target.port === undefined) continue;
      const label = `${name}-${key}`;
      const group = target.createSecurityGroup
        ? new aws.ec2.SecurityGroup(label, { vpcId: args.vpcId }, { parent: this }).id
        : pulumi.output(target.securityGroup);
      this.targetSecurityGroupIds[key] = group;
      const port = pulumi.output(target.port).apply((value) => {
        if (!Number.isInteger(value) || value < 1 || value > 65535)
          throw new Error(`Invalid port for allowedTargets.${key}`);
        return value;
      });
      const rule = { ipProtocol: "tcp", fromPort: port, toPort: port };
      new aws.vpc.SecurityGroupIngressRule(
        label,
        { ...rule, securityGroupId: group, referencedSecurityGroupId: this.securityGroupId },
        { parent: this },
      );
      new aws.vpc.SecurityGroupEgressRule(
        label,
        { ...rule, securityGroupId: this.securityGroupId, referencedSecurityGroupId: group },
        { parent: this },
      );
    }
    this.registerOutputs({
      setupUrl: this.setupUrl,
      securityGroupId: this.securityGroupId,
      targetSecurityGroupIds: this.targetSecurityGroupIds,
    });
  }
}
