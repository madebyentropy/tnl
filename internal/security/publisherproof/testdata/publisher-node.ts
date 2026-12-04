import { createPrivateKey, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { stdin } from "node:process";
import * as z from "zod";

const chunks: Buffer[] = [];
for await (const chunk of stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
const input = z
  .strictObject({
    privateKey: z.string(),
    publicKey: z.string(),
    token: z.string(),
    runProof: z.string(),
  })
  .parse(JSON.parse(Buffer.concat(chunks).toString("utf8")));
const privateKey = createPrivateKey({
  key: Buffer.from(input.privateKey, "base64"),
  type: "pkcs8",
  format: "der",
});
const publicKey = createPublicKey({
  key: Buffer.from(input.publicKey, "base64"),
  type: "spki",
  format: "der",
});
z.literal("ml-dsa-65").parse(privateKey.asymmetricKeyType);
z.literal("ml-dsa-65").parse(publicKey.asymmetricKeyType);

const [header, claims, signature] = z
  .tuple([z.string(), z.string(), z.string()])
  .parse(input.token.split("."));
z.strictObject({
  alg: z.literal("ML-DSA-65"),
  typ: z.literal("JWT"),
  kid: z.literal("key"),
}).parse(JSON.parse(Buffer.from(header, "base64url").toString("utf8")));
const payload = z
  .strictObject({
    iss: z.literal("client"),
    sub: z.literal("client"),
    aud: z.literal("https://control.example/token"),
    jti: z.string().length(32),
    grant_id: z.literal("grant"),
    iat: z.literal(1800000000),
    exp: z.literal(1800000060),
  })
  .parse(JSON.parse(Buffer.from(claims, "base64url").toString("utf8")));
if (
  !verify(null, Buffer.from(`${header}.${claims}`), publicKey, Buffer.from(signature, "base64url"))
) {
  throw new Error("Go publisher assertion did not verify");
}
const runMessage = Buffer.from("tnl publisher run v1\0svc_fixture\0retry_fixture");
if (!verify(null, runMessage, publicKey, Buffer.from(input.runProof, "base64url"))) {
  throw new Error("Go publisher run proof did not verify");
}
const nodeClaims = Buffer.from(
  JSON.stringify({ ...payload, jti: randomBytes(24).toString("base64url") }),
);
const message = `${header}.${nodeClaims.toString("base64url")}`;
process.stdout.write(
  JSON.stringify({
    token: `${message}.${sign(null, Buffer.from(message), privateKey).toString("base64url")}`,
    runProof: sign(null, runMessage, privateKey).toString("base64url"),
  }),
);
