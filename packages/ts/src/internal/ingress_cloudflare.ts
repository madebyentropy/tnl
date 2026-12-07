import { TnlError } from "../errors.js";
import {
  createIngress,
  closeIngressBody,
  type IngressProbeSocket,
  type IngressFetch,
} from "./ingress.js";

interface WorkerSocket extends IngressProbeSocket {
  accept(): void;
}

function isWorkerSocket(value: unknown): value is WorkerSocket {
  return (
    typeof value === "object" &&
    value !== null &&
    "readyState" in value &&
    typeof value.readyState === "number" &&
    "accept" in value &&
    typeof value.accept === "function" &&
    "close" in value &&
    typeof value.close === "function" &&
    "addEventListener" in value &&
    typeof value.addEventListener === "function" &&
    "removeEventListener" in value &&
    typeof value.removeEventListener === "function"
  );
}

export function createCloudflareIngress(fetchConnection: IngressFetch = fetch) {
  // Workers reject redirect: "error". manual responses still fail the exact
  // discovery/upgrade status checks without following another origin.
  const workerFetch: IngressFetch = (input, init) =>
    fetchConnection(input, { ...init, redirect: "manual" });
  return createIngress(async (url, signal) => {
    const response = await workerFetch(url.replace(/^wss:/, "https:"), {
      signal,
      credentials: "omit",
      cache: "no-store",
      headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "tnl-ingress-v1" },
    });
    const socket: unknown = Reflect.get(response, "webSocket");
    if (response.status !== 101 || !isWorkerSocket(socket)) {
      await closeIngressBody(response.body);
      throw new TnlError("sdk.ingress_unavailable");
    }
    return {
      socket,
      subprotocol: () => response.headers.get("Sec-WebSocket-Protocol") ?? "",
      start: () => socket.accept(),
    };
  }, workerFetch);
}
