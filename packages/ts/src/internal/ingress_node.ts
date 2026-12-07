import { ingressProtocol, type IngressProbeConnection } from "./ingress.js";

export async function nodeIngressProbe(
  url: string,
  signal: AbortSignal,
): Promise<IngressProbeConnection> {
  // node 22's bundled WebSocket can omit close after a connecting abort.
  // the existing pinned undici dependency confirms that closure too.
  const { WebSocket } = await import("undici");
  signal.throwIfAborted();
  const socket = new WebSocket(url, ingressProtocol);
  return { socket, subprotocol: () => socket.protocol, start: () => {} };
}
