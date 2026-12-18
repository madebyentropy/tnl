// use the customer template with private control connectivity and test CA
// roots. create a new network for every run.
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs } from "node:util";
import { parseDocument } from "yaml";
import { z } from "zod";

const { values } = parseArgs({
  options: {
    bucket: { type: "string" },
    account: { type: "string" },
    zone: { type: "string" },
    "ecs-samples": { type: "string" },
    "activation-samples": { type: "string" },
    warm: { type: "boolean", default: false },
    cpu: { type: "string" },
  },
});
const sampleCount = z.coerce.number().int().min(2).max(12).optional();
const samples = sampleCount.parse(values["ecs-samples"]);
const activations = sampleCount.parse(values["activation-samples"]);
if (values.warm && (samples || activations || values.cpu !== undefined))
  throw new Error("Warm capacity checks use the standard task without startup measurements.");
if (activations && (samples || values.cpu !== undefined))
  throw new Error("Visitor activation uses the standard publisher task and scaling policies.");
const cpu = z.enum(["256", "512", "1024"]).default("256").parse(values.cpu);
const run = randomBytes(6).toString("hex");
const bucket = z
  .string()
  .regex(/^[a-z0-9.-]+$/)
  .parse(values.bucket);
const network = `tnl-proof-${run}`;
const repository = "tnl-integration-lab";
using cleanup = new DisposableStack();
const dir = mkdtempSync(join(tmpdir(), "tnl-proof-"));
cleanup.defer(() => rmSync(dir, { recursive: true, force: true }));

function aws(...args: string[]) {
  return execFileSync("aws", [...args, "--output", "json", "--no-cli-pager"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
}
function capture(...args: string[]): unknown {
  return JSON.parse(aws(...args));
}
const account = z
  .string()
  .regex(/^\d{12}$/)
  .parse(values.account);
const zone = z
  .string()
  .regex(/^[a-z0-9]+-az[0-9]+$/)
  .parse(values.zone);
if (capture("sts", "get-caller-identity", "--query", "Account") !== account)
  throw new Error("Select the customer-lab AWS profile");
if (
  capture(
    "ec2",
    "describe-availability-zones",
    "--zone-ids",
    zone,
    "--query",
    "AvailabilityZones[0].State",
  ) !== "available"
)
  throw new Error(`Select an available customer-lab zone instead of ${zone}`);
const owner = ["--expected-bucket-owner", account];
aws("s3api", "head-bucket", "--bucket", bucket, ...owner);
const uri = z
  .string()
  .startsWith(`${account}.dkr.ecr.`)
  .parse(
    capture(
      "ecr",
      "describe-repositories",
      "--repository-names",
      repository,
      "--query",
      "repositories[0].repositoryUri",
    ),
  );
console.log(`Building ${network} in ${account}, ${zone}`);
function build() {
  const flags = ["-trimpath", "-ldflags=-s -w"];
  const env = { ...process.env, CGO_ENABLED: "0", GOOS: "linux", GOARCH: "arm64" };
  for (const name of [
    "launcher",
    "publisher",
    "pairing",
    "fixture",
    ...(samples ? ["probe"] : []),
  ]) {
    const fixture = name === "fixture";
    const probe = name === "probe";
    const binary = fixture || probe || name === "publisher" ? name : "bootstrap";
    mkdirSync(join(dir, name));
    execFileSync(
      "go",
      [
        ...(fixture ? ["test", "-c"] : ["build"]),
        ...flags,
        "-o",
        join(dir, name, binary),
        fixture
          ? "./internal/daemon"
          : probe
            ? "./development/customer-lab/probe"
            : `./deploy/aws/${name}`,
      ],
      { env, stdio: "inherit" },
    );
  }
  // go install puts cross-compiled tools in GOPATH/bin/<target>.
  const modCache = execFileSync("go", ["env", "GOMODCACHE"], { encoding: "utf8" }).trim();
  execFileSync("go", ["install", ...flags, "github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.1"], {
    env: { ...env, GOPATH: dir, GOBIN: "", GOMODCACHE: modCache },
    stdio: "inherit",
  });
  const target = process.platform === "linux" && process.arch === "arm64" ? "" : "linux_arm64";
  copyFileSync(join(dir, "bin", target, "pebble"), join(dir, "fixture", "pebble"));
}
build();
function push(name: string, dockerfile: string) {
  const tag = `${name}-${run}`;
  execFileSync(
    "docker",
    [
      "buildx",
      "build",
      "--quiet",
      "--provenance=false",
      "--platform",
      "linux/arm64",
      "--push",
      "--tag",
      `${uri}:${tag}`,
      "-f",
      dockerfile,
      join(dir, name),
    ],
    { stdio: "inherit" },
  );
  cleanup.defer(() => {
    const failures = capture(
      "ecr",
      "batch-delete-image",
      "--repository-name",
      repository,
      "--image-ids",
      `imageTag=${tag}`,
      "--query",
      "failures",
    );
    if (!Array.isArray(failures) || failures.length) throw new Error(`Could not remove ${tag}`);
  });
  return z
    .string()
    .regex(/^sha256:[a-f0-9]{64}$/)
    .parse(
      capture(
        "ecr",
        "describe-images",
        "--repository-name",
        repository,
        "--image-ids",
        `imageTag=${tag}`,
        "--query",
        "imageDetails[0].imageDigest",
      ),
    );
}
const fixtureImage = push("fixture", "development/customer-lab/fixture.Dockerfile");
// create rather than update: only ever clean up stacks created by this run.
function createStack(name: string, file: string, parameters: Record<string, string>) {
  return z
    .string()
    .startsWith("arn:aws:cloudformation:")
    .parse(
      capture(
        "cloudformation",
        "create-stack",
        "--stack-name",
        name,
        "--template-body",
        `file://${file}`,
        "--capabilities",
        "CAPABILITY_IAM",
        "--parameters",
        JSON.stringify(
          Object.entries(parameters).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          })),
        ),
        "--query",
        "StackId",
      ),
    );
}
function waitStack(stack: string, action: "create" | "update" | "delete") {
  aws("cloudformation", "wait", `stack-${action}-complete`, "--stack-name", stack);
}
const networkId = createStack(network, "development/customer-lab/fixture.yaml", {
  Run: run,
  ZoneId: zone,
  Artifacts: bucket,
  Image: `${uri}@${fixtureImage}`,
  Samples: String(samples ?? 0),
  ActivationSamples: String(activations ?? 0),
  Warm: String(values.warm),
  PublisherCPU: cpu,
});
cleanup.defer(() => {
  console.log(`Removing ${network}`);
  aws("cloudformation", "delete-stack", "--stack-name", networkId);
  waitStack(networkId, "delete");
});
waitStack(networkId, "create");
const outputs = z
  .array(z.object({ OutputKey: z.string(), OutputValue: z.string() }))
  .parse(
    capture(
      "cloudformation",
      "describe-stacks",
      "--stack-name",
      network,
      "--query",
      "Stacks[0].Outputs",
    ),
  );
function output(key: string) {
  const value = outputs.find((o) => o.OutputKey === key)?.OutputValue;
  if (!value) throw new Error(`missing lab output: ${key}`);
  return value;
}
const task = z
  .string()
  .startsWith("arn:aws:ecs:")
  .parse(
    capture(
      "ecs",
      "run-task",
      "--cluster",
      output("Cluster"),
      "--task-definition",
      output("Task"),
      "--launch-type",
      "FARGATE",
      "--client-token",
      `${network}-${run}`,
      "--network-configuration",
      JSON.stringify({
        awsvpcConfiguration: {
          subnets: [output("Subnet")],
          securityGroups: [output("Server")],
          assignPublicIp: "ENABLED",
        },
      }),
      "--query",
      "tasks[0].taskArn",
    ),
  );
console.log(`Running ${task} (logs: ${output("Logs")})`);
const object = ["--bucket", bucket, "--key", `fixture/${run}.json`, ...owner];
const cluster = ["--cluster", output("Cluster")];
let stopped = false;
cleanup.defer(() => aws("s3api", "delete-object", ...object));
cleanup.defer(() => {
  if (!stopped) {
    aws("ecs", "stop-task", ...cluster, "--task", task);
    aws("ecs", "wait", "tasks-stopped", ...cluster, "--tasks", task);
  }
});
aws("s3api", "wait", "object-exists", ...object);
const path = join(dir, "fixture.json");
aws("s3api", "get-object", ...object, path);
const fixture = z
  .object({
    team: z.string().regex(/^[a-z0-9-]+$/),
    address: z.string().regex(/^10\.84\.0\.\d+$/),
    roots: z.string().startsWith("-----BEGIN CERTIFICATE-----"),
  })
  .parse(JSON.parse(readFileSync(path, "utf8")));

function record(action: "CREATE" | "DELETE") {
  return z.string().parse(
    capture(
      "route53",
      "change-resource-record-sets",
      "--hosted-zone-id",
      output("Zone"),
      "--change-batch",
      JSON.stringify({
        Changes: [
          {
            Action: action,
            ResourceRecordSet: {
              Name: "*.private.integration.test.",
              Type: "A",
              TTL: 10,
              ResourceRecords: [{ Value: fixture.address }],
            },
          },
        ],
      }),
      "--query",
      "ChangeInfo.Id",
    ),
  );
}
const dns = record("CREATE");
cleanup.defer(() => record("DELETE"));

for (const name of ["pairing", "publisher"]) {
  const certs = join(dir, name, "certs");
  mkdirSync(certs, { recursive: true });
  writeFileSync(join(certs, "lab.pem"), fixture.roots);
}
for (const file of ["LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt"])
  copyFileSync(file, join(dir, "publisher", file));
let dockerfile = readFileSync("deploy/aws/publisher/Dockerfile", "utf8").replace(
  "COPY publisher /publisher",
  "COPY publisher /publisher\nCOPY certs/lab.pem /certs/lab.pem",
);
if (samples) {
  copyFileSync(join(dir, "probe", "probe"), join(dir, "publisher", "probe"));
  dockerfile += "\nCOPY probe /probe\n";
}
writeFileSync(join(dir, "publisher", "Dockerfile"), dockerfile);

function archive(name: string, ...files: string[]) {
  const file = join(dir, `${name}-${run}.zip`);
  execFileSync("zip", ["-X", file, ...files], { cwd: join(dir, name) });
  const digest = createHash("sha256").update(readFileSync(file)).digest("hex");
  aws(
    "s3api",
    "put-object",
    "--bucket",
    bucket,
    "--key",
    `${digest}.zip`,
    "--body",
    file,
    "--if-none-match",
    "*",
    ...owner,
  );
  cleanup.defer(() =>
    aws("s3api", "delete-object", "--bucket", bucket, "--key", `${digest}.zip`, ...owner),
  );
  return digest;
}
const pairing = archive("pairing", "bootstrap", "certs/lab.pem");
const launcher = archive("launcher", "bootstrap");
const image = push("publisher", join(dir, "publisher", "Dockerfile")).slice(7);

const template = parseDocument(readFileSync("deploy/aws/stack.yaml", "utf8"));
if (template.errors.length) throw new Error("invalid publisher template");
if (samples) {
  // the fixture is the only desired-count writer during these measurements.
  template.deleteIn(["Resources", "Scaling"]);
  template.deleteIn(["Resources", "Capacity"]);
  template.setIn(["Resources", "Service", "Properties", "DesiredCount"], 0);
  const taskPath = ["Resources", "Task", "Properties"];
  template.setIn([...taskPath, "Cpu"], cpu);
  template.setIn([...taskPath, "Memory"], String(Number(cpu) * 2));
  template.setIn(
    [...taskPath, "ContainerDefinitions", 0, "HealthCheck", "Command"],
    ["CMD", "/probe"],
  );
}
const pairingPath = ["Resources", "Pairing", "Properties"];
template.setIn([...pairingPath, "VpcConfig"], {
  SubnetIds: [output("Subnet")],
  SecurityGroupIds: [output("Clients")],
});
template.setIn(
  ["Resources", "PairingRole", "Properties", "ManagedPolicyArns"],
  ["arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"],
);
template.setIn([...pairingPath, "Environment", "Variables", "SSL_CERT_DIR"], "/var/task/certs");
template.addIn(["Resources", "Task", "Properties", "ContainerDefinitions", 0, "Environment"], {
  Name: "SSL_CERT_DIR",
  Value: "/certs",
});
const file = join(dir, "lab.yaml");
writeFileSync(file, template.toString({ lineWidth: 0 }));
aws("route53", "wait", "resource-record-sets-changed", "--id", dns);
const stacks = new Map<string, string>();
cleanup.defer(() => {
  using finish = new DisposableStack();
  for (const [name, id] of stacks) {
    console.log(`Removing ${name}`);
    const certificates = capture(
      "cloudformation",
      "list-stack-resources",
      "--stack-name",
      id,
      "--query",
      "StackResourceSummaries[?LogicalResourceId=='Certificates'].PhysicalResourceId | [0]",
    );
    aws("cloudformation", "delete-stack", "--stack-name", id);
    finish.defer(() => {
      waitStack(id, "delete");
      // production retains certificate buckets. delete only this fixture's
      // records, then require an empty bucket before removing it.
      if (certificates) {
        const store = z.string().startsWith(`${name}-certificates-`).parse(certificates);
        const objects = capture(
          "s3api",
          "list-objects-v2",
          "--bucket",
          store,
          "--prefix",
          "certificates/",
          ...owner,
          "--query",
          "Contents[].Key",
        );
        for (const key of z
          .array(z.string().startsWith("certificates/"))
          .nullable()
          .parse(objects) ?? []) {
          aws("s3api", "delete-object", "--bucket", store, "--key", key, ...owner);
        }
        aws("s3api", "delete-bucket", "--bucket", store, ...owner);
      }
    });
  }
});
const name = `tnl-ecs-${run}`;
console.log(`Deploying ${name}`);
const parameters = {
  Integration: name,
  MinTasks: samples || values.warm ? "1" : "0",
  Team: fixture.team,
  Artifacts: bucket,
  Vpc: output("Vpc"),
  Subnets: output("Subnet"),
  SecurityGroups: output("Clients"),
  PublicEgress: "ServiceManaged",
  // exceed the two-minute process lease but reach forced cutoff in the lab.
  DrainSeconds: samples || values.warm ? "180" : "181",
  ControlUrl: "https://control.private.integration.test",
  PairingDigest: pairing,
  Repository: repository,
  ImageDigest: image,
  LauncherDigest: launcher,
};
const stackId = createStack(name, file, parameters);
stacks.set(name, stackId);
waitStack(name, "create");
if (!samples && !values.warm) {
  // keep certificate issuance in the first timed start. stop the setup task
  // before approval and prove that a real stack update keeps zero capacity.
  const [setup] = z
    .tuple([z.string().startsWith("arn:aws:ecs:")])
    .parse(
      capture(
        "ecs",
        "list-tasks",
        "--cluster",
        name,
        "--service-name",
        name,
        "--query",
        "taskArns",
      ),
    );
  aws("ecs", "update-service", "--cluster", name, "--service", name, "--desired-count", "0");
  aws("ecs", "wait", "tasks-stopped", "--cluster", name, "--tasks", setup);
  const previous = resource("Task");
  updateStack({ DrainSeconds: "180" });
  if (resource("Task") === previous) throw new Error("Task definition did not change at zero");
  console.log(`Stopped the setup task and rolled out a new task definition at zero on ${name}`);
}
function signal(phase: "ready" | "warm" | "updated") {
  aws("s3api", "put-object-tagging", ...object, "--tagging", `TagSet=[{Key=stack,Value=${phase}}]`);
}
signal("ready");

function resource(logicalID: string) {
  return z
    .string()
    .min(1)
    .parse(
      capture(
        "cloudformation",
        "describe-stack-resource",
        "--stack-name",
        stackId,
        "--logical-resource-id",
        logicalID,
        "--query",
        "StackResourceDetail.PhysicalResourceId",
      ),
    );
}

function phase() {
  return capture(
    "s3api",
    "get-object-tagging",
    ...object,
    "--query",
    "TagSet[?Key=='stack'].Value | [0]",
  );
}

// only the deployer can edit the stack or read IAM. keep a transaction open
// through separate permission and capacity changes.
async function changeStack() {
  const role = resource("ExecutionRole");
  const launcher = resource("Launcher");
  const installation = resource("Installation");
  const roleID = () => capture("iam", "get-role", "--role-name", role, "--query", "Role.RoleId");
  const before = z.string().min(1).parse(roleID());
  const service = () =>
    z
      .object({
        desiredCount: z.literal(1),
        runningCount: z.literal(1),
        taskDefinition: z.string(),
        deployments: z.tuple([z.object({ id: z.string() })]),
      })
      .parse(
        capture(
          "ecs",
          "describe-services",
          "--cluster",
          name,
          "--services",
          name,
          "--query",
          "services[0]",
        ),
      );
  const active = service();
  const region = stackId.split(":")[3];
  const grants = {
    RdsInstances: `arn:aws:rds:${region}:${account}:db:${name}`,
    RdsClusters: `arn:aws:rds:${region}:${account}:cluster:${name}`,
    EksClusters: `arn:aws:eks:${region}:${account}:cluster/${name}`,
  };
  function update(changes: Record<string, string>) {
    updateStack(changes);
    const after = service();
    if (
      roleID() !== before ||
      resource("Launcher") !== launcher ||
      resource("Installation") !== installation ||
      after.taskDefinition !== active.taskDefinition ||
      after.deployments[0].id !== active.deployments[0].id
    )
      throw new Error(
        "Stack update replaced the installation, launcher, publisher role or ECS deployment",
      );
  }
  for (const enable of [true, false]) {
    console.log(`${enable ? "Adding" : "Removing"} discovery permissions on ${name}`);
    update(enable ? grants : { RdsInstances: "", RdsClusters: "", EksClusters: "" });
    const resources = z
      .array(z.string())
      .parse(
        capture(
          "iam",
          "get-role-policy",
          "--role-name",
          role,
          "--policy-name",
          "Runtime",
          "--query",
          "PolicyDocument.Statement[?starts_with(to_string(Action), 'rds:') || starts_with(to_string(Action), 'eks:')].Resource[]",
        ),
      );
    if (
      resources.length !== (enable ? 3 : 0) ||
      (enable && Object.values(grants).some((arn) => !resources.includes(arn)))
    )
      throw new Error("Publisher role did not receive the exact requested discovery permissions");
  }
  for (const minimum of ["1", "0"]) {
    console.log(`Setting MinTasks=${minimum} on ${name}`);
    update({ MinTasks: minimum });
    checkLauncher(launcher, minimum === "0");
    if (minimum === "1") {
      signal("warm");
      await until("warm transaction check", 2, () => phase() === "verified");
    }
  }
  signal("updated");
}

function updateStack(changes: Record<string, string>) {
  aws(
    "cloudformation",
    "update-stack",
    "--stack-name",
    stackId,
    "--use-previous-template",
    "--capabilities",
    "CAPABILITY_IAM",
    "--parameters",
    JSON.stringify([
      ...Object.keys(parameters)
        .filter((key) => !(key in changes))
        .map((ParameterKey) => ({
          ParameterKey,
          UsePreviousValue: true,
        })),
      ...Object.entries(changes).map(([ParameterKey, ParameterValue]) => ({
        ParameterKey,
        ParameterValue,
      })),
    ]),
  );
  waitStack(stackId, "update");
}

function checkLauncher(launcher: string, enabled: boolean) {
  const region = stackId.split(":")[3];
  const mode = capture(
    "lambda",
    "get-function-configuration",
    "--function-name",
    launcher,
    "--query",
    "Environment.Variables.ON_DEMAND",
  );
  const grants = z
    .array(z.object({ Action: z.array(z.string()), Resource: z.string() }))
    .parse(
      capture(
        "iam",
        "get-role-policy",
        "--role-name",
        resource("LauncherRole"),
        "--policy-name",
        "Launch",
        "--query",
        "PolicyDocument.Statement[?contains(to_string(Action), 'ecs:')]",
      ),
    );
  if (
    mode !== String(enabled) ||
    grants.length !== Number(enabled) ||
    grants.some(
      (g) =>
        g.Resource !== `arn:aws:ecs:${region}:${account}:service/${name}/${name}` ||
        g.Action.toSorted().join(",") !== "ecs:DescribeServices,ecs:UpdateService",
    )
  )
    throw new Error("Launcher mode or ECS permissions did not follow MinTasks");
}

let needUpdate = !samples && !activations;
async function until(
  description: string,
  minutes: number,
  check: () => boolean | Promise<boolean>,
) {
  const deadline = Date.now() + minutes * 60_000;
  while (!(await check())) {
    if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${description}`);
    await delay(5000);
  }
}
await until("PostgreSQL tests", 56, async () => {
  const state = z
    .object({
      lastStatus: z.string(),
      containers: z.array(z.object({ name: z.string(), exitCode: z.number().optional() })),
    })
    .parse(capture("ecs", "describe-tasks", ...cluster, "--tasks", task, "--query", "tasks[0]"));
  if (state.lastStatus !== "STOPPED") {
    if (needUpdate) {
      const step = phase();
      if (step === "scaled" && values.warm) {
        checkLauncher(resource("Launcher"), false);
        const previous = resource("Task");
        console.log(`Rolling out a new task definition above the minimum on ${name}`);
        updateStack({ DrainSeconds: "181" });
        if (resource("Task") === previous) throw new Error("Task definition did not change");
        signal("updated");
        needUpdate = false;
      } else if (step === "transaction" && !values.warm) {
        await changeStack();
        needUpdate = false;
      }
    }
    return false;
  }
  stopped = true;
  const messages = z
    .array(z.string())
    .parse(
      capture(
        "logs",
        "filter-log-events",
        "--log-group-name",
        output("Logs"),
        "--log-stream-names",
        `test/fixture/${task.split("/").at(-1)}`,
        "--query",
        samples || activations
          ? "events[?contains(message, 'customer_lab_') || contains(message, 'PASS') || contains(message, 'FAIL') || contains(message, 'panic:')].message"
          : "events[].message",
      ),
    );
  for (const line of messages) console.log(line);
  if (activations) {
    // a slow launch can span more than one dispatch window. capture the
    // first invocation too, before teardown removes the log group.
    const starts = z
      .array(z.number())
      .parse(
        capture(
          "logs",
          "filter-log-events",
          "--log-group-name",
          `/tnl/integrations/${name}`,
          "--filter-pattern",
          '"START RequestId"',
          "--query",
          `events[?contains(logStreamName, '/${resource("Launcher")}[')].timestamp`,
        ),
      );
    for (const start of starts) console.log(`launcher_start at=${new Date(start).toISOString()}`);
  }
  if (
    state.containers.find((c) => c.name === "fixture")?.exitCode !== 0 ||
    !messages.some((line) => line.startsWith("--- PASS: TestIntegrationAWSPostgres "))
  ) {
    throw new Error("Customer-lab PostgreSQL tests failed");
  }
  return true;
});
if (activations) console.log("Visitor activation measurements complete.");
else if (values.warm) console.log("Warm capacity and CloudFormation rollout passed.");
else if (samples) console.log("ECS startup and capacity measurements complete.");
else console.log("Fargate activation, handoff, scale-in, rollback and cutoff passed.");
