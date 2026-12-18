import { publisher, publish, response } from "../../src/browser.js";
import type { WasmPublisherHost } from "../../src/internal/connector/wasm_abi.js";

export async function exerciseBrowserPublication() {
  const exited = Promise.withResolvers<void>();
  const completed = Promise.withResolvers<void>();
  let restored: number[] | undefined;
  let applicationResponse: string | undefined;
  const scope = JSON.stringify({ assignment_certificates: 1 });
  const controlUrl = "https://control.example.test";
  let runClosed = false;
  window.publisherRuntimeForTest = {
    exited: exited.promise,
    bridge: {
      async createDeployment() {
        throw new Error("publishing must not require connector authority");
      },
      async openPublisher(_selection, host) {
        await host.authorize("registration", host.signal);
        const release = await host.storage.lock(scope, "certificate", host.signal);
        try {
          const record = await host.storage.read(scope, "certificate", 64, host.signal);
          restored = Array.from(record ?? []);
          await host.storage.write(scope, "certificate", new Uint8Array([1, 2, 3]), host.signal);
          await host.storage.sync(scope, "certificate", host.signal);
        } finally {
          await release();
        }
        return {
          publisherIdentityID: `pub_${"P".repeat(22)}`,
          environmentID: `dpl_${"E".repeat(22)}`,
          controlUrl,
          closed: exited.promise,
          async close() {},
          async publish(_encoded: string, run: WasmPublisherHost) {
            applicationResponse = await (
              await run.fetch(new Request("https://app.example.test/"))
            ).text();
            return {
              public: true,
              url: "https://app.example.test",
              run: {
                serviceID: `svc_${"S".repeat(22)}`,
                serviceRunID: `srun_${"R".repeat(22)}`,
                runNumber: "1",
              },
              ready: Promise.resolve(),
              closed: completed.promise,
              async close() {
                runClosed = true;
                completed.resolve();
              },
            };
          },
        };
      },
      async close() {
        if (!runClosed) throw new Error("go runtime exited before publication joined");
        exited.resolve();
      },
    },
  };
  const production = await publisher({
    project: "acme/shop",
    environment: "production",
    reference: `setup_${"A".repeat(22)}`,
    controlUrl,
    authorize: async () => "fixture-evidence",
  });
  const publication = await publish(production, "web", () => response("browser handler"));
  await publication.close();
  await production.close();
  return { restored, applicationResponse };
}
