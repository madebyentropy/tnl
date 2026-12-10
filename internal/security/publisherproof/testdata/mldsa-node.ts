import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { stdin } from "node:process";
import * as z from "zod";

const chunks: Buffer[] = [];
for await (const chunk of stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
const encoded = z
  .strictObject({
    privateKey: z.string(),
    publicKey: z.string(),
    message: z.string(),
    signature: z.string(),
  })
  .parse(JSON.parse(Buffer.concat(chunks).toString("utf8")));
const privateKey = createPrivateKey({
  key: Buffer.from(encoded.privateKey, "base64"),
  type: "pkcs8",
  format: "der",
});
const publicKey = createPublicKey({
  key: Buffer.from(encoded.publicKey, "base64"),
  type: "spki",
  format: "der",
});
z.literal("ml-dsa-65").parse(privateKey.asymmetricKeyType);
z.literal("ml-dsa-65").parse(publicKey.asymmetricKeyType);
const message = Buffer.from(encoded.message, "base64");
const signature = Buffer.from(encoded.signature, "base64");
if (!verify(null, message, publicKey, signature)) throw new Error("Go signature did not verify");
signature[0] = (signature[0] ?? 0) ^ 1;
if (verify(null, message, publicKey, signature)) throw new Error("modified signature verified");
process.stdout.write(
  JSON.stringify({
    node: process.version,
    openssl: process.versions.openssl,
    publicKey: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    signature: sign(null, message, privateKey).toString("base64"),
  }),
);
