// both stacks use the customer template with private control connectivity,
// test CA roots and a shorter VM lifetime. use a new network for every run.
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
  },
});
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
  for (const name of ["launcher", "publisher", "pairing", "fixture"]) {
    const fixture = name === "fixture";
    const binary = fixture ? name : name === "publisher" ? "guest" : "bootstrap";
    mkdirSync(join(dir, name));
    execFileSync(
      "go",
      [
        ...(fixture ? ["test", "-c"] : ["build"]),
        ...flags,
        "-o",
        join(dir, name, binary),
        fixture ? "./internal/daemon" : `./deploy/aws/${name}`,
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
function waitStack(stack: string, action: "create" | "delete") {
  aws("cloudformation", "wait", `stack-${action}-complete`, "--stack-name", stack);
}
const networkId = createStack(network, "development/customer-lab/fixture.yaml", {
  Run: run,
  ZoneId: zone,
  Artifacts: bucket,
  Image: `${uri}@${fixtureImage}`,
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
const dockerfile = readFileSync("development/customer-lab/Dockerfile", "utf8").replace(
  "COPY guest /guest",
  "COPY guest /guest\nCOPY certs/lab.pem /certs/lab.pem",
);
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
const guest = archive("publisher", "guest", "Dockerfile", "certs/lab.pem");
const launcher = archive("launcher", "bootstrap");
const image = push("publisher", join(dir, "publisher", "Dockerfile")).slice(7);

const template = parseDocument(readFileSync("deploy/aws/stack.yaml", "utf8"));
if (template.errors.length) throw new Error("invalid publisher template");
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
template.addIn(["Resources", "Image", "Properties", "EnvironmentVariables"], {
  Key: "SSL_CERT_DIR",
  Value: "/certs",
});
template.addIn(["Resources", "Task", "Properties", "ContainerDefinitions", 0, "Environment"], {
  Name: "SSL_CERT_DIR",
  Value: "/certs",
});
template.setIn(
  ["Resources", "Launcher", "Properties", "Environment", "Variables", "MAX_SECONDS"],
  "600",
);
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
for (const compute of ["ecs", "microvm"]) {
  const name = `tnl-${compute === "ecs" ? "ecs" : "vm"}-${run}`;
  console.log(`Deploying ${name}`);
  const parameters = {
    Integration: name,
    Team: fixture.team,
    Compute: compute,
    Artifacts: bucket,
    Vpc: output("Vpc"),
    Subnets: output("Subnet"),
    SecurityGroups: output("Clients"),
    PublicEgress: "ServiceManaged",
    IdleSeconds: "60",
    // exceed the two-minute process lease but reach forced cutoff in the lab.
    DrainSeconds: "180",
    ControlUrl: "https://control.private.integration.test",
    PairingDigest: pairing,
    Repository: repository,
    ImageDigest: image,
    GuestDigest: guest,
    LauncherDigest: launcher,
  };
  stacks.set(name, createStack(name, file, parameters));
}
async function until(description: string, minutes: number, check: () => boolean) {
  const deadline = Date.now() + minutes * 60_000;
  while (!check()) {
    if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${description}`);
    await delay(5000);
  }
}
const imageArn = `arn:aws:lambda:${uri.split(".")[3]}:${account}:microvm-image:tnl-vm-${run}`;
function microvms() {
  return z
    .array(
      z.object({
        microvmId: z.string().startsWith("microvm-"),
        imageArn: z.literal(imageArn),
        state: z.string(),
      }),
    )
    .parse(
      capture(
        "lambda-microvms",
        "list-microvms",
        "--image-identifier",
        imageArn,
        "--query",
        "items",
      ),
    );
}
// destroying the image while a guest is running leaves a failed stack.
// on failure stop the demand source before removing only this run's guests.
await using guests = new AsyncDisposableStack();
for (const id of stacks.values()) waitStack(id, "create");
guests.defer(async () => {
  if (!stopped) {
    aws("ecs", "stop-task", ...cluster, "--task", task);
    aws("ecs", "wait", "tasks-stopped", ...cluster, "--tasks", task);
    stopped = true;
  }
  const terminating = new Set<string>();
  await until("fixture guests to terminate", 3, () => {
    const active = microvms().filter((vm) => vm.state !== "TERMINATED");
    for (const vm of active) {
      if (vm.state !== "TERMINATING" && !terminating.has(vm.microvmId)) {
        aws("lambda-microvms", "terminate-microvm", "--microvm-identifier", vm.microvmId);
        terminating.add(vm.microvmId);
      }
    }
    return active.length === 0;
  });
});
await until("PostgreSQL tests", 46, () => {
  const state = z
    .object({
      lastStatus: z.string(),
      containers: z.array(z.object({ name: z.string(), exitCode: z.number().optional() })),
    })
    .parse(capture("ecs", "describe-tasks", ...cluster, "--tasks", task, "--query", "tasks[0]"));
  if (state.lastStatus !== "STOPPED") return false;
  stopped = true;
  const messages = z
    .array(z.string())
    .parse(
      capture(
        "logs",
        "get-log-events",
        "--log-group-name",
        output("Logs"),
        "--log-stream-name",
        `test/fixture/${task.split("/").at(-1)}`,
        "--query",
        "events[].message",
      ),
    );
  for (const line of messages) console.log(line);
  if (
    state.containers.find((c) => c.name === "fixture")?.exitCode !== 0 ||
    !messages.some((line) => line.startsWith("--- PASS: TestIntegrationAWSPostgres "))
  ) {
    throw new Error("Customer-lab PostgreSQL tests failed");
  }
  return true;
});
await until("both idle VMs to terminate", 2, () => {
  const vms = microvms();
  return vms.length === 2 && vms.every((vm) => vm.state === "TERMINATED");
});
guests.move();
console.log("ECS handoff, scale-in, rollback and cutoff passed; both MicroVMs terminated.");
