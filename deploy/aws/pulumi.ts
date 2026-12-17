import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export interface Compute {
  minTasks?: pulumi.Input<number>;
  maxTasks?: pulumi.Input<number>;
  drainTimeout?: pulumi.Input<string>;
}

export interface IntegrationArgs {
  team: pulumi.Input<string>;
  server?: pulumi.Input<string>;
  vpcId: pulumi.Input<string>;
  subnetIds: pulumi.Input<pulumi.Input<string>[]>;
  securityGroupIds?: pulumi.Input<pulumi.Input<string>[]>;
  compute?: Compute;
  publicEgress?: pulumi.Input<boolean>;
  // for an infrastructure-first deployment, use your own regional artifacts.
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

  constructor(name: string, args: IntegrationArgs, opts?: pulumi.ComponentResourceOptions) {
    super("tnl:aws:Integration", name, {}, opts);
    const { minTasks = 1, maxTasks = 2, drainTimeout = "1h" } = args.compute ?? {};
    const bounds = pulumi.all([minTasks, maxTasks]).apply(([min, max]) => {
      if (!Number.isInteger(min) || !Number.isInteger(max) || min < 0 || max < 1 || max < min)
        throw new Error("Use whole task counts with 0 <= minTasks <= maxTasks and maxTasks >= 1");
      return { min: String(min), max: String(max) };
    });
    const parameters: Record<string, pulumi.Input<string>> = {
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
    this.registerOutputs({ setupUrl: this.setupUrl, securityGroupId: this.securityGroupId });
  }
}
