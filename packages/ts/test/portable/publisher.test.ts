import { afterEach, expect, test, vi } from "vitest";
import { publish as publishService, publisher } from "../../src/browser.js";
import type { WasmBridge, WasmPublisherHost } from "../../src/internal/connector/wasm_abi.js";
import { createPublisherStorageHost } from "../../src/internal/portable/storage-host.js";
import type { PublisherStorage } from "../../src/internal/portable/storage.js";

const mocks = vi.hoisted(() => ({ load: vi.fn() }));
vi.mock("../../src/internal/connector/wasm_loader.js", () => ({ loadWasm: mocks.load }));

const environmentID = `dpl_${"D".repeat(22)}`;
const publisherIdentityID = `pub_${"P".repeat(22)}`;
const controlUrl = "https://control.example.test";
const options = {
  project: "team/project",
  environment: "production",
  controlUrl,
  reference: `setup_${"A".repeat(22)}`,
  authorize: async (_request: string, _signal: AbortSignal) => "evidence",
};

function fixture() {
  const events: string[] = [];
  const live = Promise.withResolvers<void>();
  const exited = Promise.withResolvers<void>();
  const records = new Map<string, Uint8Array>();
  const publisherStorage: PublisherStorage = {
    async get(key) {
      return records.get(key);
    },
    async put(key, value) {
      records.set(key, value);
    },
    async delete(key) {
      records.delete(key);
    },
    async sync() {},
    async withLock(_name, operation) {
      return operation();
    },
  };
  const publish = vi.fn(async (_selection: string, _host: WasmPublisherHost) => ({
    public: true,
    url: "https://web.example.test",
    run: {
      serviceID: `svc_${"S".repeat(22)}`,
      serviceRunID: `srun_${"R".repeat(22)}`,
      runNumber: "1",
    },
    ready: Promise.resolve(),
    closed: live.promise,
    async close() {
      events.push("run:closing");
      await live.promise;
      events.push("run:joined");
    },
  }));
  const ended = Promise.withResolvers<void>();
  const owner = {
    publisherIdentityID,
    environmentID,
    closed: ended.promise,
    controlUrl,
    publish,
    async close() {
      events.push("owner:close");
    },
  };
  const bridge = {
    openPublisher: vi.fn(
      async (_selection: string, _host: Parameters<NonNullable<WasmBridge["openPublisher"]>>[1]) =>
        owner,
    ),
    close: vi.fn(async () => {
      events.push("runtime:close");
      exited.resolve();
    }),
  };
  mocks.load.mockResolvedValue({ bridge, exited: exited.promise });
  return { events, live, ended, publisherStorage, records, bridge, publish };
}

afterEach(() => {
  mocks.load.mockReset();
});

test.each(["auto", "prefer-direct"] as const)(
  "captures %s on the portable publisher owner",
  async (pathSelection) => {
    const f = fixture();
    const owner = await publisher({
      ...options,
      publisherStorage: f.publisherStorage,
      pathSelection,
    });
    expect(JSON.parse(f.bridge.openPublisher.mock.calls[0]?.[0] ?? "")).toMatchObject({
      path_selection: pathSelection,
    });
    await owner.close();
  },
);

test("rejects an invalid publisher preference before loading WASM", async () => {
  const f = fixture();
  await expect(
    // @ts-expect-error invalid JavaScript options are rejected at runtime.
    publisher({ ...options, publisherStorage: f.publisherStorage, pathSelection: "direct-first" }),
  ).rejects.toMatchObject({ code: "sdk.configuration_invalid" });
  expect(mocks.load).not.toHaveBeenCalled();
});

test.each([
  { enrollment: "old" },
  { instance: "old" },
  { environment: "local" },
  { reference: "bad" },
  { controlUrl: `${controlUrl}/path` },
  { project: "unqualified" },
  { authorize: undefined },
])("invalid app selection fails before loading wasm: %j", async (invalid) => {
  const input = Object.assign({}, options, invalid);
  await expect(publisher(input)).rejects.toMatchObject({ code: "sdk.configuration_invalid" });
  expect(mocks.load).not.toHaveBeenCalled();
});

test("app publication joins the run before releasing its identity and interrupts authorization", async () => {
  const f = fixture();
  const authorize = vi.fn(options.authorize);
  const owner = await publisher({
    ...options,
    publisherStorage: f.publisherStorage,
    authorize,
    resources: { connectorPeers: 512, connector: { streams: 512, receiveBytes: 64 << 20 } },
  });
  expect(owner.publisherIdentityID).toBe(publisherIdentityID);
  expect(owner.environmentID).toBe(environmentID);
  expect(owner).not.toHaveProperty("connect");
  expect(authorize).not.toHaveBeenCalled();
  const call = f.bridge.openPublisher.mock.calls[0];
  if (call === undefined) throw new Error("publisher bridge was not called");
  const [selection, host] = call;
  expect(JSON.parse(selection)).toEqual({
    control_url: controlUrl,
    project: options.project,
    environment: options.environment,
    reference: options.reference,
  });
  const attempt = new AbortController();
  expect(await host.authorize("signed registration", attempt.signal)).toBe("evidence");
  attempt.abort();
  expect(authorize.mock.calls[0]?.[1].aborted).toBe(true);
  await host.authorize("renewal", new AbortController().signal);
  expect(authorize.mock.calls[1]?.[1].aborted).toBe(false);
  await publishService(owner, "web", () => new Response("application"));
  expect(JSON.parse(f.publish.mock.calls[0]?.[0] ?? "")).toEqual({
    service: "web",
    resources: { connector_peers: 512, connector: { streams: 512, receive_bytes: 64 << 20 } },
  });
  const closing = owner.close();
  expect(authorize.mock.calls[1]?.[1].aborted).toBe(true);
  expect(owner.close()).toBe(closing);
  await vi.waitFor(() => expect(f.events).toEqual(["run:closing"]));
  await expect(owner.publish("web", () => new Response())).rejects.toMatchObject({
    code: "sdk.client_closed",
  });
  f.live.resolve();
  await closing;
  expect(f.events).toEqual(["run:closing", "run:joined", "owner:close", "runtime:close"]);
});

test("loss of the process lease closes the runtime even with no service runs", async () => {
  const f = fixture();
  const owner = await publisher({ ...options, publisherStorage: f.publisherStorage });
  f.ended.reject(new Error("lease expired"));
  await vi.waitFor(() => expect(owner.closed).toBe(true));
  await owner.close();
  expect(f.events).toEqual(["owner:close", "runtime:close"]);
});

test("the app rejects malformed environment handles and still joins their cleanup", async () => {
  const f = fixture();
  const bridge = f.bridge.openPublisher;
  bridge.mockImplementation(async () => ({
    publisherIdentityID,
    environmentID: "malformed",
    closed: f.ended.promise,
    controlUrl,
    publish: f.publish,
    async close() {
      f.events.push("owner:close");
    },
  }));
  await expect(
    publisher({ ...options, publisherStorage: f.publisherStorage }),
  ).rejects.toMatchObject({
    code: "sdk.wasm_invalid",
  });
  expect(f.events).toEqual(["owner:close", "runtime:close"]);
});

test("assignment certificates cannot collide with legacy scopes or reopen enrollment slots", async () => {
  const f = fixture();
  const host = createPublisherStorageHost(f.publisherStorage);
  const signal = new AbortController().signal;
  const assignment = JSON.stringify({ assignment_certificates: 1 });
  await expect(
    host.read(JSON.stringify({ publisher_slot: "default" }), "identity.json", 32, signal),
  ).rejects.toMatchObject({ code: "sdk.publisher_storage_invalid" });
  const certificate = JSON.stringify({
    control_url: controlUrl,
    team_id: "team",
    publisher_identity_id: publisherIdentityID,
  });
  await host.write(assignment, "certificate", Uint8Array.of(1), signal);
  await expect(
    host.write(certificate, "certificate", Uint8Array.of(2), signal),
  ).rejects.toMatchObject({
    code: "sdk.publisher_storage_invalid",
  });
  await expect(host.read(certificate, "certificate", 32, signal)).rejects.toMatchObject({
    code: "sdk.publisher_storage_invalid",
  });
  expect(await host.read(assignment, "certificate", 32, signal)).toEqual(Uint8Array.of(1));
  expect(f.records.size).toBe(1);
});
