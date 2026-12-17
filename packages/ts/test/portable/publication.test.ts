import { inspect } from "node:util";
import { afterEach, expect, test, vi } from "vitest";
import { createClient } from "../helpers/portable-client.js";
import { connect, deployment as browserDeployment, publish, publisher } from "../../src/browser.js";
import { response } from "../../src/index.js";
import type { WasmBridge, WasmPublisherHost } from "../../src/internal/connector/wasm_abi.js";
import type { PublisherStorage } from "../../src/internal/portable/storage.js";
import {
  DurableObjectPublisher,
  type DurableObjectPublisherState,
  type DurableObjectWasmPublisherOptions,
} from "../../src/durable-object.js";
import { portableSQLite } from "../helpers/portable-sqlite.js";

const mocks = vi.hoisted(() => ({ load: vi.fn(), browserStorage: vi.fn() }));
vi.mock("../../src/internal/connector/wasm_loader.js", () => ({ loadWasm: mocks.load }));
vi.mock("../../src/internal/portable/storage-browser.js", () => ({
  createBrowserPublisherStorage: mocks.browserStorage,
}));

function storage() {
  const records = new Map<string, Uint8Array>();
  return {
    get: vi.fn(async (key: string) => records.get(key)?.slice()),
    put: vi.fn(async (key: string, bytes: Uint8Array) => {
      records.set(key, bytes.slice());
    }),
    delete: vi.fn(async (key: string) => {
      records.delete(key);
    }),
    sync: vi.fn(async () => {}),
    async withLock<Value>(_key: string, operation: () => Promise<Value>) {
      return operation();
    },
    close: vi.fn(async () => {}),
  } satisfies PublisherStorage & { close(): Promise<void> };
}

function deferred<Value = void>() {
  const value = Promise.withResolvers<Value>();
  void value.promise.catch(() => {});
  return value;
}

function fixture() {
  const exited = deferred();
  const publications: ReturnType<typeof publication>[] = [];
  const events: string[] = [];
  const connection = {
    metadata: { key: "db:binding", protocol: "postgres", hostname: "db.example.test" },
    open: vi.fn(),
    fetch: vi.fn(),
    close: vi.fn(async () => {
      events.push("connection:close");
    }),
  };
  const connector = {
    connect: vi.fn(async () => connection),
    close: vi.fn(async () => {
      events.push("connector:close");
    }),
  };
  function publication(encoded: string, host: WasmPublisherHost) {
    const ready = deferred();
    const closed = deferred();
    ready.resolve();
    const raw = {
      public: true,
      url: "https://app.example.test",
      run: {
        serviceID: `svc_${"S".repeat(22)}`,
        serviceRunID: `srun_${"R".repeat(22)}`,
        runNumber: "1",
      },
      ready: ready.promise,
      closed: closed.promise,
      exportCertificate: vi.fn<() => Promise<unknown>>(),
      close: vi.fn(async () => {
        events.push("publication:close");
        ready.reject(new DOMException("stopped", "AbortError"));
        closed.resolve();
      }),
    };
    return { encoded, host, ready, closed, raw };
  }
  const openPublisher = vi.fn(
    async (
      _options: string,
      host: Parameters<NonNullable<WasmBridge["openPublisher"]>>[1],
    ): Promise<unknown> => {
      await host.authorize("signed registration", new AbortController().signal);
      return {
        publisherIdentityID: `pub_${"P".repeat(22)}`,
        environmentID: `dpl_${"D".repeat(22)}`,
        controlUrl: "https://control.example.test",
        closed: exited.promise,
        publish: bridge.publish,
        close: async () => {},
      };
    },
  );
  const bridge = {
    openPublisher,
    createDeployment: vi.fn(async () => connector),
    publish: vi.fn(async (encoded: string, host: WasmPublisherHost): Promise<unknown> => {
      const value = publication(encoded, host);
      publications.push(value);
      return value.raw;
    }),
    close: vi.fn(async () => {
      events.push("runtime:close");
      exited.resolve();
    }),
  };
  const store = storage();
  mocks.load.mockResolvedValue({ bridge, exited: exited.promise });
  mocks.browserStorage.mockReturnValue(store);
  return { bridge, connector, connection, publications, events, store, publication };
}

const privateRun = {
  serviceID: `svc_${"S".repeat(22)}`,
  serviceRunID: `srun_${"R".repeat(22)}`,
  runNumber: "1",
};

const authorization = {
  project: "acme/shop",
  environment: "production",
  reference: `setup_${"A".repeat(22)}`,
  controlUrl: "https://control.example.test",
  authorize: async () => "private-evidence",
};

function connector() {
  return createClient({
    project: "acme/shop",
    token: "private-credential",
    services: { app: { protocol: "http" }, db: { protocol: "postgres" } },
  }).deployment("production");
}

function createDurableObjectPublisher(
  state: DurableObjectPublisherState,
  options: DurableObjectWasmPublisherOptions,
) {
  return new DurableObjectPublisher(state, {
    ...options,
    createPublisher: ({ configuration, authorize, signal, storage }) =>
      publisher({
        project: configuration.project,
        environment: configuration.environment,
        reference: configuration.reference,
        controlUrl: configuration.controlUrl,
        authorize,
        signal,
        publisherStorage: storage,
      }),
  });
}

afterEach(() => {
  mocks.load.mockReset();
  mocks.browserStorage.mockReset();
});

test("the same joined Go failure is not reported again as independent cleanup damage", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  const published = await remote.publish("app", async () => new Response("ok"));
  const source = Object.assign(new Error("secret joined Go failure"), {
    code: "sdk.connection_unavailable",
    failureID: "publication-42",
    diagnostic: { result: "deadline", nativeCode: "deadline" },
  });
  const raw = f.publications[0];
  if (raw === undefined) throw new Error("missing publication");
  raw.raw.close.mockRejectedValue(source);
  raw.closed.reject(source);
  await expect(published.wait()).rejects.toMatchObject({
    code: "sdk.publication_failed",
    failureID: "publication-42",
  });
  await expect(published.close()).rejects.toMatchObject({
    code: "sdk.publication_failed",
    failureID: "publication-42",
    diagnostic: { result: "deadline" },
  });
  await remote.close().catch(() => {});
});
test("individual path headers reach portable handlers and standard Request clones", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  const published = await remote.publish("app", async (request) => {
    expect(request.clone().headers.get("Tnl-To-Publisher-Relay-Region")).toBe(
      request.headers.get("Tnl-To-Publisher-Relay-Region"),
    );
    return Response.json(request.headers.get("Tnl-To-Publisher-Relay-Region"));
  });
  const host = f.publications[0]?.host;
  if (host === undefined) throw new Error("missing publication fixture");
  const requests = ["aws:us-east-1", "future-provider:region", undefined];
  const replies = await Promise.all(
    requests.map(async (region) => {
      const request = new Request("https://app.example.test/", {
        headers: region ? { "Tnl-To-Publisher-Relay-Region": region } : {},
      });
      return (await host.fetch(request)).json();
    }),
  );
  expect(replies).toEqual(["aws:us-east-1", "future-provider:region", null]);
  await published.close();
  await remote.close();
});

test("exports only the bridge's current certificate and fences closure", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  const published = await remote.publish("app", () => new Response());
  const snapshot = f.publications[0]?.raw.exportCertificate;
  if (snapshot === undefined) throw new Error("missing publication fixture");
  const first = {
    certificate: { certificatePEM: "chain", privateKeyPEM: "private" },
    expiresAt: 1000,
  };
  const replacement = { ...first, expiresAt: 2000 };
  snapshot.mockResolvedValueOnce(first).mockResolvedValueOnce(replacement);
  const value = await published.exportCertificate();
  expect(value).toEqual(first);
  expect(Object.isFrozen(value.certificate)).toBe(true);
  await expect(published.exportCertificate()).resolves.toEqual(replacement);
  snapshot.mockRejectedValueOnce(new Error("private supplier failure"));
  await expect(published.exportCertificate()).rejects.toMatchObject({
    code: "sdk.certificate_unavailable",
  });
  await published.close();
  await expect(published.exportCertificate()).rejects.toMatchObject({
    code: "sdk.certificate_unavailable",
  });
  expect(snapshot).toHaveBeenCalledTimes(3);
  await remote.close();
});

test("named private publications wait for readiness and omit the public URL", async () => {
  const f = fixture();
  const ready = deferred();
  const closed = deferred();
  const entered = deferred();
  const close = vi.fn(async () => closed.resolve());
  f.bridge.publish.mockImplementationOnce(async () => {
    entered.resolve();
    return { public: false, run: privateRun, ready: ready.promise, closed: closed.promise, close };
  });
  const remote = await publisher(authorization);
  const reached = vi.fn();
  const pending = remote.publish("app", () => new Response());
  void pending.then(reached);
  await entered.promise;
  expect(reached).not.toHaveBeenCalled();
  ready.resolve();
  const publication = await pending;
  expect(publication).not.toHaveProperty("url");
  expect(publication).not.toHaveProperty("publisherURL");
  await publication.close();
  await publication.wait();
  await remote.close();
  expect(close).toHaveBeenCalledOnce();
});

test("browser connector keys cannot start publisher WASM or use the local sign-in", async () => {
  fixture();
  const remote = browserDeployment("production", {
    project: "acme/shop",
    token: "private-credential",
    services: { app: { protocol: "http" }, db: { protocol: "postgres" } },
  });
  expect(mocks.load).not.toHaveBeenCalled();
  await connect(remote, "db");
  expect(mocks.load).toHaveBeenCalledExactlyOnceWith(
    new URL("../../src/wasm/connector.wasm", import.meta.url),
  );
  // @ts-expect-error remote handles are connector-only.
  await expect(publish(remote, "app", () => new Response())).rejects.toMatchObject({
    code: "sdk.configuration_invalid",
  });
  // @ts-expect-error portable clients cannot request a temporary URL.
  await expect(publish(remote, () => new Response())).rejects.toMatchObject({
    code: "sdk.configuration_invalid",
  });
  expect(mocks.load).toHaveBeenCalledOnce();
  expect(mocks.browserStorage).not.toHaveBeenCalled();
  const owner = await publisher(authorization);
  await publish(owner, "app", () => new Response());
  expect(mocks.load).toHaveBeenNthCalledWith(
    2,
    new URL("../../src/wasm/publisher.wasm", import.meta.url),
  );
  await owner.close();
  await remote.close();
});

test("supplied certificate sources stay outside public selection JSON and can replace material", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  let current = { certificatePEM: "public-chain-one", privateKeyPEM: "PRIVATE KEY ONE" };
  const published = await remote.publish("app", () => new Response("app"), {
    certificate: (signal) => {
      signal.throwIfAborted();
      return current;
    },
  });
  const started = f.publications[0];
  if (started?.host.certificate === undefined)
    throw new Error("missing private certificate source");
  expect(started.encoded).not.toContain("PRIVATE KEY");
  const signal = new AbortController().signal;
  expect(await started.host.certificate(signal)).toEqual(current);
  current = { certificatePEM: "public-chain-two", privateKeyPEM: "PRIVATE KEY TWO" };
  expect(await started.host.certificate(signal)).toEqual(current);
  expect(inspect(published)).not.toContain("PRIVATE KEY");
  expect(JSON.stringify(published)).not.toContain("PRIVATE KEY");
  await published.close();
  await expect(started.host.certificate(signal)).rejects.toMatchObject({ name: "AbortError" });
  await remote.close();
});

test("named publication uses the publisher ABI and browser storage by default", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  const handler = vi.fn((request: Request) =>
    response(request.headers.get("cookie"), {
      headers: [
        ["set-cookie", "one=1"],
        ["set-cookie", "two=2"],
      ],
    }),
  );
  const published = await remote.publish("app", handler, { telemetry: false });
  expect(published.url).toBe("https://app.example.test");
  expect(published.run).toEqual({
    serviceID: `svc_${"S".repeat(22)}`,
    serviceRunID: `srun_${"R".repeat(22)}`,
    runNumber: "1",
  });
  expect(Object.isFrozen(published.run)).toBe(true);
  const started = f.publications[0];
  if (started === undefined) throw new Error("missing publication");
  expect(JSON.parse(started.encoded)).toEqual({
    service: "app",
  });
  expect(mocks.browserStorage).toHaveBeenCalledOnce();
  expect(f.bridge.createDeployment).not.toHaveBeenCalled();
  expect(started.host).not.toHaveProperty("controlFetch");
  expect(started.host).not.toHaveProperty("storage");
  const request = new Request("https://app.example.test/");
  Object.defineProperty(request, "headers", { value: new Headers({ cookie: "private-cookie" }) });
  const result = await started.host.fetch(request);
  expect(handler).toHaveBeenCalledOnce();
  expect(request.clone().headers.get("cookie")).toBe("private-cookie");
  expect(await result.text()).toBe("private-cookie");
  expect(result.headers.getSetCookie()).toEqual(["one=1", "two=2"]);
  expect(JSON.stringify(published)).not.toContain("private-evidence");
  await published.close();
  await published.wait();
  await expect(started.host.fetch(new Request("https://app.example.test/"))).rejects.toMatchObject({
    name: "AbortError",
  });
  expect(handler).toHaveBeenCalledOnce();
  expect(f.bridge.close).not.toHaveBeenCalled();
  await remote.close();
  expect(f.bridge.close).toHaveBeenCalledOnce();
  expect(f.store.close).toHaveBeenCalledOnce();
});

test("portable run aliases retain immutable exact metadata without number rounding", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  const reference = {
    serviceID: `svc_${"S".repeat(22)}`,
    serviceRunID: `srun_${"R".repeat(22)}`,
    runNumber: "9223372036854775807",
  };
  f.bridge.publish.mockImplementation(async (encoded, host) => {
    const started = f.publication(encoded, host);
    f.publications.push(started);
    return {
      ...started.raw,
      run: reference,
      publisherURL: "https://p-aaaaaaaaaaaaaaaaaaaaaaaaaa.example.test",
    };
  });
  const published = await remote.publish("app", () => new Response("app"));
  expect(published.publisherURL).toBe("https://p-aaaaaaaaaaaaaaaaaaaaaaaaaa.example.test");
  expect(published.run).toEqual(reference);
  reference.serviceRunID = `srun_${"X".repeat(22)}`;
  expect(published.run?.serviceRunID).toBe(`srun_${"R".repeat(22)}`);
  await remote.close();
});

test("paired publishers require a name and cannot override the assignment", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  const handler = () => new Response();
  // @ts-expect-error no temporary allocation on a paired publisher.
  await expect(remote.publish(handler)).rejects.toMatchObject({
    code: "sdk.configuration_invalid",
  });
  for (const override of [
    { public: false },
    { requirePostQuantum: false },
    { requirePostQuantum: true },
    { access: { mode: "anonymous", ip: ["192.0.2.0/24"] } },
    { limits: { requests: 50, concurrency: 3, rate: { requests: 7, per: "1m" } } },
    { credential: "retired" },
  ]) {
    await expect(
      remote.publish("app", handler, { telemetry: false, ...override }),
    ).rejects.toMatchObject({
      code: "sdk.configuration_invalid",
    });
  }
  expect(f.bridge.publish).not.toHaveBeenCalled();
  await remote.close();
});

test("publishing and connecting load separate modules with separate resources and authority", async () => {
  const f = fixture();
  const remote = createClient({
    project: "acme/shop",
    token: "private-credential",
    services: { app: { protocol: "http" }, db: { protocol: "postgres" } },
    connectorResources: { streams: 512, receiveBytes: 128 << 20 },
  }).deployment("production");
  const owner = await publisher({
    ...authorization,
    resources: { streams: 8192, httpPending: 2048 },
  });
  await Promise.all([owner.publish("app", () => new Response("app")), remote.connect("db")]);
  expect(mocks.load.mock.calls).toEqual(
    expect.arrayContaining([
      [new URL("https://fixture.test/connector.wasm")],
      [new URL("../../src/wasm/publisher.wasm", import.meta.url)],
    ]),
  );
  expect(mocks.load).toHaveBeenCalledTimes(2);
  expect(f.bridge.createDeployment).toHaveBeenCalledWith(
    {
      project: "acme/shop",
      name: "production",
      credential: "private-credential",
      services: [],
      resources: { streams: 512, receive_bytes: 128 << 20 },
    },
    expect.any(Object),
    expect.any(AbortSignal),
  );
  expect(f.bridge.publish).toHaveBeenCalledWith(
    expect.stringContaining('"resources":{"streams":8192,"http_pending":2048}'),
    expect.anything(),
  );
  await owner.close();
  expect(f.connection.close).not.toHaveBeenCalled();
  await remote.close();
  expect(f.connection.close).toHaveBeenCalledOnce();
  expect(f.connector.close).toHaveBeenCalledOnce();
  expect(f.publications[0]?.raw.close).toHaveBeenCalledOnce();
  expect(f.bridge.close).toHaveBeenCalledTimes(2);
  expect(f.events.at(-1)).toBe("runtime:close");
});

test("connect-only clients never initialize publisher storage", async () => {
  const f = fixture();
  const remote = connector();
  await remote.connect("db");
  expect(mocks.browserStorage).not.toHaveBeenCalled();
  await remote.close();
  expect(f.store.close).not.toHaveBeenCalled();
});

test("supplied publisher storage remains application-owned", async () => {
  const f = fixture();
  const custom = storage();
  const remote = await publisher({ ...authorization, publisherStorage: custom });
  await remote.publish("app", () => new Response());
  expect(mocks.browserStorage).not.toHaveBeenCalled();
  await remote.close();
  expect(custom.close).not.toHaveBeenCalled();
  expect(f.bridge.close).toHaveBeenCalledOnce();
});

test("unsupported native listener options and invalid names reject before starting a run", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  await expect(
    remote.publish("app", () => new Response(), { targetHostname: "localhost" }),
  ).rejects.toMatchObject({ code: "sdk.capability_unsupported" });
  await expect(
    remote.publish("app", () => new Response(), { telemetry: true }),
  ).rejects.toMatchObject({ code: "sdk.capability_unsupported" });
  await expect(remote.publish("invalid/service", () => new Response())).rejects.toMatchObject({
    code: "sdk.configuration_invalid",
  });
  await expect(
    remote.publish("app", () => new Response(), {
      // @ts-expect-error named publication cannot replace saved visitor policy.
      access: "anonymous",
    }),
  ).rejects.toMatchObject({ code: "sdk.configuration_invalid" });
  expect(f.bridge.publish).not.toHaveBeenCalled();
  await remote.close();
});

test("close during pre-readiness startup aborts and joins the exact Go publication", async () => {
  const f = fixture();
  const entered = deferred();
  const ready = deferred();
  const closed = deferred();
  const close = vi.fn(async () => {
    ready.reject(new Error("publisher stopped before readiness"));
    closed.resolve();
  });
  f.bridge.publish.mockImplementationOnce(async () => {
    entered.resolve();
    return {
      public: true,
      url: "https://app.example.test",
      ready: ready.promise,
      closed: closed.promise,
      close,
    };
  });
  const remote = await publisher(authorization);
  const pending = remote.publish("app", () => new Response());
  const rejected = expect(pending).rejects.toMatchObject({ name: "AbortError" });
  await entered.promise;
  const cleanup = remote.close();
  await Promise.all([rejected, cleanup]);
  expect(close).toHaveBeenCalledOnce();
  expect(f.bridge.close).toHaveBeenCalledOnce();
});

test("late startup acknowledgments remain owned when close races acquisition", async () => {
  const f = fixture();
  const entered = deferred();
  const acquired = deferred<unknown>();
  f.bridge.publish.mockImplementationOnce(async () => {
    entered.resolve();
    return acquired.promise;
  });
  const remote = await publisher(authorization);
  const pending = remote.publish("app", () => new Response());
  const rejected = expect(pending).rejects.toMatchObject({ name: "AbortError" });
  await entered.promise;
  let joined = false;
  const cleanup = remote.close().then(() => {
    joined = true;
  });
  await Promise.resolve();
  expect(joined).toBe(false);
  const closed = deferred();
  const close = vi.fn(async () => {
    closed.resolve();
  });
  acquired.resolve({
    public: true,
    url: "https://app.example.test",
    ready: Promise.resolve(),
    closed: closed.promise,
    close,
  });
  await Promise.all([rejected, cleanup]);
  expect(close).toHaveBeenCalledOnce();
  expect(f.bridge.close).toHaveBeenCalledOnce();
});

test("publication and publisher close wait for Go's joined closed promise", async () => {
  const f = fixture();
  const closed = deferred();
  const close = vi.fn(async () => {});
  f.bridge.publish.mockResolvedValueOnce({
    public: true,
    url: "https://app.example.test",
    run: {
      serviceID: `svc_${"S".repeat(22)}`,
      serviceRunID: `srun_${"R".repeat(22)}`,
      runNumber: "1",
    },
    ready: Promise.resolve(),
    closed: closed.promise,
    close,
  });
  const remote = await publisher(authorization);
  const publication = await remote.publish("app", () => new Response());
  let joined = false;
  const stopping = publication.close().then(() => {
    joined = true;
  });
  const cleanup = remote.close();
  await Promise.resolve();
  expect(joined).toBe(false);
  expect(f.bridge.close).not.toHaveBeenCalled();
  closed.resolve();
  await Promise.all([stopping, cleanup]);
  expect(close).toHaveBeenCalledOnce();
  expect(f.bridge.close).toHaveBeenCalledOnce();
});

test("draining keeps admitted callbacks and certificate work under their run-owned signals", async () => {
  const f = fixture();
  const remote = await publisher(authorization);
  const certificate = { certificatePEM: "chain", privateKeyPEM: "private" };
  const handler = vi.fn(() => new Response("admitted"));
  const published = await remote.publish("app", handler, { certificate: () => certificate });
  const started = f.publications[0];
  if (started?.host.certificate === undefined) throw new Error("missing publisher fixture");
  const entered = deferred();
  const finish = deferred();
  started.raw.close.mockImplementation(async () => {
    entered.resolve();
    await finish.promise;
    started.closed.resolve();
  });
  const stopping = published.close();
  try {
    await entered.promise;
    expect(started.host.signal?.aborted).toBe(true);
    // the real go owner fenced admission before invoking this callback.
    // publication cancellation is not this already-admitted request's lifetime.
    const response = await started.host.fetch(new Request("https://app.example.test/"));
    expect(await response.text()).toBe("admitted");
    expect(handler).toHaveBeenCalledOnce();
    const operation = new AbortController();
    expect(await started.host.certificate(operation.signal)).toEqual(certificate);
    operation.abort();
    await expect(started.host.certificate(operation.signal)).rejects.toMatchObject({
      name: "AbortError",
    });
  } finally {
    finish.resolve();
    await stopping;
    await remote.close();
  }
  await expect(started.host.fetch(new Request("https://app.example.test/"))).rejects.toMatchObject({
    name: "AbortError",
  });
  expect(handler).toHaveBeenCalledOnce();
});

test("closing one publisher never stops a sibling Go runtime", async () => {
  const a = fixture();
  const first = await publisher(authorization);
  await first.publish("app", () => new Response("first"));
  const b = fixture();
  const sibling = await publisher(authorization);
  await sibling.publish("app", () => new Response("sibling"));
  await first.close();
  expect(a.bridge.close).toHaveBeenCalledOnce();
  expect(b.bridge.close).not.toHaveBeenCalled();
  expect(b.publications[0]?.raw.close).not.toHaveBeenCalled();
  const host = b.publications[0]?.host;
  if (host === undefined) throw new Error("missing sibling host");
  expect(await (await host.fetch(new Request("https://app.example.test/"))).text()).toBe("sibling");
  await sibling.close();
});

test("startup errors and independent cleanup failures are both preserved and redacted", async () => {
  const f = fixture();
  const ready = deferred();
  const closed = deferred();
  const entered = deferred();
  const close = vi.fn(async () => {
    closed.resolve();
    throw new Error("private-credential: cleanup-secret");
  });
  f.bridge.publish.mockImplementationOnce(async () => {
    entered.resolve();
    return {
      public: true,
      url: "https://app.example.test",
      ready: ready.promise,
      closed: closed.promise,
      close,
    };
  });
  const remote = await publisher(authorization);
  const pending = remote.publish("app", () => new Response());
  const failed = expect(pending).rejects.toMatchObject({
    errors: [
      expect.objectContaining({ code: "sdk.publication_failed" }),
      expect.objectContaining({ code: "sdk.publication_cleanup_failed" }),
    ],
  });
  await entered.promise;
  ready.reject(new Error("private-credential: startup-secret"));
  await failed;
  try {
    await pending;
  } catch (error) {
    expect(inspect(error)).not.toContain("private-credential");
    expect(inspect(error)).not.toContain("cleanup-secret");
    expect(inspect(error)).not.toContain("startup-secret");
  }
  await expect(remote.close()).rejects.toMatchObject({
    errors: [expect.objectContaining({ code: "sdk.publication_cleanup_failed" })],
  });
  // closed settled, so go's run and host cleanup were joined despite the failure.
  expect(f.bridge.close).toHaveBeenCalledOnce();
});

test("cancellation never hides an independent startup cleanup failure", async () => {
  const f = fixture();
  const entered = deferred();
  const ready = deferred();
  const closed = deferred();
  f.bridge.publish.mockImplementationOnce(async () => {
    entered.resolve();
    return {
      public: true,
      url: "https://app.example.test",
      ready: ready.promise,
      closed: closed.promise,
      async close() {
        ready.reject(new DOMException("canceled", "AbortError"));
        closed.resolve();
        throw new Error("private-credential cleanup-secret");
      },
    };
  });
  const remote = await publisher(authorization);
  const pending = remote.publish("app", () => new Response());
  const rejected = expect(pending).rejects.toMatchObject({
    errors: [
      expect.objectContaining({ name: "AbortError" }),
      expect.objectContaining({ code: "sdk.publication_cleanup_failed" }),
    ],
  });
  await entered.promise;
  const cleanup = remote.close();
  const cleanupFailed = expect(cleanup).rejects.toBeInstanceOf(AggregateError);
  await Promise.all([rejected, cleanupFailed]);
  expect(f.bridge.close).toHaveBeenCalledOnce();
  try {
    await cleanup;
  } catch (error) {
    expect(inspect(error)).not.toContain("private-credential");
    expect(inspect(error)).not.toContain("cleanup-secret");
  }
});

test("closed publications do not consume retained-publication capacity forever", async () => {
  fixture();
  const remote = await publisher(authorization);
  for (let index = 0; index < 70; index++)
    await (await remote.publish("app", () => new Response()))[Symbol.asyncDispose]();
  await remote.close();
});

test("a durable restart reauthorizes and reopens SQLite certificate storage through the publisher ABI", async () => {
  const sqlite = portableSQLite();
  try {
    const f = fixture();
    const authorize = vi.fn(async () => "private-evidence");
    const options = {
      configuration: {
        project: "acme/shop",
        environment: "production",
        service: "app",
        controlUrl: "https://control.example.test",
        reference: `setup_${"A".repeat(22)}`,
      },
      authorize,
      handler: () => () => new Response("durable"),
    };
    const first = createDurableObjectPublisher(sqlite.state, options);
    await first.ready;
    const published = await first.start();
    expect(f.bridge.publish).toHaveBeenCalledOnce();
    const host = f.bridge.openPublisher.mock.calls[0]?.[1];
    if (host === undefined) throw new Error("missing durable host");
    const scope = JSON.stringify({ assignment_certificates: 1 });
    const release = await host.storage.lock(scope, "certificate", new AbortController().signal);
    await host.storage.write(
      scope,
      "certificate",
      new Uint8Array([1, 2]),
      new AbortController().signal,
    );
    await host.storage.sync(scope, "certificate", new AbortController().signal);
    await release();
    expect(mocks.browserStorage).not.toHaveBeenCalled();
    await published.close();
    const secondRuntime = fixture();
    const second = createDurableObjectPublisher(sqlite.state, options);
    await second.ready;
    const restarted = await second.start();
    expect(authorize).toHaveBeenCalledTimes(2);
    const restored = secondRuntime.bridge.openPublisher.mock.calls[0]?.[1];
    if (restored === undefined) throw new Error("missing restarted host");
    expect(
      await restored.storage.read(scope, "certificate", 16, new AbortController().signal),
    ).toEqual(new Uint8Array([1, 2]));
    await restarted.close();
    expect(
      JSON.stringify(sqlite.database.prepare("SELECT key FROM tnl_publisher_records_v1").all()),
    ).not.toContain("private-evidence");
  } finally {
    sqlite.close();
  }
});
