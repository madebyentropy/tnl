import { createHash, randomBytes } from "node:crypto";
import { isIP } from "node:net";
export { safeCauses as networkFailure } from "../src/diagnostics.ts";

export function publicClientRandomID(random: Uint8Array) {
  if (random.byteLength !== 32) return undefined;
  return createHash("sha256").update(random).digest("hex").slice(0, 32);
}

export function networkAddressID(address: string) {
  const family = isIP(address);
  if (family === 0) return undefined;
  const canonical = family === 6 ? new URL(`http://[${address}]`).hostname.slice(1, -1) : address;
  return createHash("sha256").update(canonical).digest("hex").slice(0, 32);
}

// make one tag per fresh HTTPS connection, not per retry group. keep the
// normal HTTP/1.1 offer; the tag is not a protocol the publisher selects.
export function newVisitorProbeTag() {
  const nonce = randomBytes(16);
  return {
    ALPNProtocols: ["http/1.1", `tnl-probe-${nonce.toString("hex")}`],
    clientHelloId: createHash("sha256").update(nonce).digest("hex").slice(0, 32),
  };
}
