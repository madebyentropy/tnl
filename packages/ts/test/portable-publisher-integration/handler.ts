import { check } from "./fixture.ts";

// all calls enter this handler through the real go service owner. there is no
// replacement publisher, relay, authorization backend, or local HTTP listener.
export function publisherHandler(runtime: string) {
  let release: (() => void) | undefined;
  let canceled = false;
  let requestAborted = false;
  let calls = 0;
  const uploadEntered = Promise.withResolvers<void>();
  const encoder = new TextEncoder();
  const handle = async (request: Request): Promise<Response> => {
    calls++;
    const path = new URL(request.url).pathname;
    check(request.headers.get("Tnl-Access-Token") === null, "visitor credential reached handler");
    if (path === "/network-path") return Response.json(Object.fromEntries(request.headers));
    if (path === "/evidence") return Response.json({ canceled, requestAborted, calls });
    if (path === "/release") {
      check(release !== undefined, "response was not streaming before release");
      release();
      return new Response("released");
    }
    if (path === "/echo")
      return new Response(request.body, {
        headers: { "Content-Type": "application/octet-stream" },
      });
    if (path === "/upload-drain") {
      check(request.body !== null, "drain upload has no body");
      const reader = request.body.getReader();
      const chunks: ArrayBuffer[] = [];
      try {
        for (;;) {
          const next = await reader.read();
          if (next.done) break;
          chunks.push(new Uint8Array(next.value).buffer);
          uploadEntered.resolve();
        }
      } finally {
        reader.releaseLock();
      }
      return new Response(new Blob(chunks));
    }
    if (path === "/stream") {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          release = () => {
            controller.enqueue(encoder.encode("last\n"));
            controller.close();
          };
          controller.enqueue(encoder.encode("first\n"));
        },
      });
      return new Response(body, { headers: { "Content-Type": "application/octet-stream" } });
    }
    if (path === "/cancel") {
      canceled = false;
      requestAborted = false;
      request.signal.addEventListener(
        "abort",
        () => {
          requestAborted = true;
        },
        { once: true },
      );
      return new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(encoder.encode("cancel-ready\n"));
          },
          cancel() {
            canceled = true;
          },
        }),
        { headers: { "Content-Type": "application/octet-stream" } },
      );
    }
    return new Response("portable-publisher", { headers: { "X-Publisher-Runtime": runtime } });
  };
  return {
    handle,
    calls: () => calls,
    uploadEntered: uploadEntered.promise,
    get streaming() {
      return release !== undefined;
    },
    releaseStream() {
      const finish = release;
      release = undefined;
      finish?.();
    },
  };
}
