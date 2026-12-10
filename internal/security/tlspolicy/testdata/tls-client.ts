import { stdin } from "node:process";
import { connect } from "node:tls";
import * as z from "zod";

const chunks: Buffer[] = [];
for await (const chunk of stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
const input = z
  .strictObject({
    address: z.string(),
    group: z.enum(["X25519MLKEM768", "X25519"]),
    certificate: z.string(),
  })
  .parse(JSON.parse(Buffer.concat(chunks).toString("utf8")));
const [host, port] = input.address.split(":");
if (!host || !port) throw new Error("missing TLS endpoint");
const socket = connect({
  host,
  port: Number(port),
  servername: "localhost",
  ca: input.certificate,
  minVersion: "TLSv1.3",
  maxVersion: "TLSv1.3",
  ecdhCurve: input.group,
  rejectUnauthorized: true,
});
let rejected = false;
await new Promise<void>((resolve, reject) => {
  socket.once("secureConnect", () => {
    if (input.group !== "X25519MLKEM768" || !socket.authorized || socket.isSessionReused()) {
      socket.destroy();
      reject(new Error("TLS policy was not enforced"));
    }
  });
  const response: Buffer[] = [];
  socket.on("data", (data: Buffer) => response.push(data));
  socket.once("error", (error: Error & { code?: string }) => {
    if (input.group === "X25519" && error.code === "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE") {
      rejected = true;
      resolve();
    } else {
      reject(error);
    }
  });
  socket.once("end", () => {
    if (Buffer.concat(response).toString("utf8") !== "ok") {
      reject(new Error("missing authenticated TLS response"));
    } else {
      resolve();
    }
  });
});
socket.destroy();
process.stdout.write(
  `${JSON.stringify({ node: process.version, openssl: process.versions.openssl, group: input.group, rejected })}\n`,
);
