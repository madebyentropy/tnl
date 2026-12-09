import * as z from "zod/mini";
import { publicationFailureFields } from "./publication_failure.js";
export {
  publicationFailureDiagnosticSchema,
  type PublicationFailureDiagnostic,
} from "./publication_failure.js";

const id = (prefix: string) => z.string().check(z.regex(new RegExp(`^${prefix}_[A-Za-z0-9]{22}$`)));
const nonnegative = () => z.int().check(z.minimum(0), z.maximum(Number.MAX_SAFE_INTEGER));

export const publicationDiagnosticSchema = z.strictObject({
  ...publicationFailureFields,
  kind: z.literal(["lifecycle", "visitor"]),
  phase: z.literal([
    "starting",
    "prepared",
    "ready",
    "shutdown_requested",
    "visitors",
    "relay_control",
    "close_run",
    "audit",
    "completed",
    "run_joined",
    "handler_cleanup",
    "allocation_cleanup",
    "closed",
    "reserve",
    "ack_relay",
    "serve",
    "read_metadata",
    "read_first_visitor_byte",
    "check_visitor_source",
    "visitor_tls",
    "admit_http",
    "serve_http",
  ]),
  runID: z.optional(id("srun")),
  visitorConnectionID: z.optional(id("vc")),
  publisherConnectionID: z.optional(id("pc")),
  relayRunID: z.optional(id("rr")),
  ingressRunID: z.optional(id("ir")),
  sequence: z.int().check(z.minimum(1), z.maximum(Number.MAX_SAFE_INTEGER)),
  atUnixMS: nonnegative(),
  elapsedMS: nonnegative(),
  shutdownDeadlineMS: z.optional(nonnegative()),
  suppressed: nonnegative(),
  sampled: z.optional(z.boolean()),
  tlsCompleted: z.boolean(),
  httpRequestReceived: z.boolean(),
  capacityRequested: z.boolean(),
  capacityAcknowledged: z.boolean(),
});

export type PublicationDiagnostic = Readonly<z.infer<typeof publicationDiagnosticSchema>>;
