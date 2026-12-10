import { expect, test } from "vitest";
import { publisherDeploymentReportSchema } from "../../src/internal/management/zod.gen.js";

const report = (provider: string) => ({
  deployment_id: "private-deployment",
  provider,
  replica_key: "replica-1",
  instance: "process-1",
  image: `registry.example/publisher@sha256:${"a".repeat(64)}`,
  software_version: "v1.2.3",
  template_version: "1",
  template_sha256: "b".repeat(64),
});

test.each(["aws", "fly", "hetzner", "local", "private-cloud-2", "a", "a".repeat(32)])(
  "deployment reports retain provider label %s without enumerating integrations",
  (provider) => {
    expect(publisherDeploymentReportSchema.parse(report(provider))).toEqual(report(provider));
  },
);

test.each([
  "",
  "AWS",
  "-aws",
  "aws-",
  "2cloud",
  "private cloud",
  "cloud/name",
  "cloud\nname",
  "a".repeat(33),
])("deployment reports reject invalid provider label %j", (provider) => {
  const result = publisherDeploymentReportSchema.safeParse(report(provider));
  expect(result.success).toBe(false);
  if (!result.success)
    for (const issue of result.error.issues) expect(issue.path).toEqual(["provider"]);
});
