import * as z from "zod/mini";
import { hostOrigin, httpsOriginSchema, releaseIDSchema } from "./peers/host.ts";

export const CONFIG_PATH = "/__keepalive/config";
export const CREDENTIALS_PATH = "/__keepalive/credentials";
export const INVITATION_PATH = "/__keepalive/invitation";
export const READY_HEADER = "X-Keepalive-Ready";

export const invitationSchema = z.uuid();
const turn = {
  requestID: invitationSchema,
  releaseID: releaseIDSchema,
  registration: z.string().check(z.minLength(1), z.maxLength(16_384)),
  renewal: z.boolean(),
};
export const credentialRequest = z.discriminatedUnion("bootstrap", [
  z.strictObject({ ...turn, bootstrap: z.literal(true) }),
  z.strictObject({
    ...turn,
    bootstrap: z.literal(false),
    inviter: httpsOriginSchema.check(z.refine((origin) => hostOrigin(origin))),
  }),
]);
export const hostEvidence = z.strictObject({
  host_key: z.string().check(z.regex(/^[A-Za-z0-9_-]+$/)),
  host_assertion: z.string().check(z.regex(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/)),
});
export const hostingConfig = z.strictObject({
  controlURL: httpsOriginSchema,
  project: z.string().check(z.regex(/^[a-z0-9][a-z0-9-]{0,62}\/[a-z][a-z0-9-]{0,62}$/)),
  reference: z.string().check(z.regex(/^setup_[A-Za-z0-9]{22}$/)),
  siteOrigin: httpsOriginSchema,
  startHost: z.hostname(),
});
