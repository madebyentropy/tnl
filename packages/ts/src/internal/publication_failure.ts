import * as z from "zod/mini";

export const publicationFailureFields = {
  result: z.literal([
    "pending",
    "ok",
    "deadline",
    "reset",
    "canceled",
    "timeout",
    "closed",
    "eof",
    "postgres",
    "error",
  ]),
  nativeCode: z.optional(
    z.literal([
      "deadline",
      "ECONNRESET",
      "ECONNABORTED",
      "EPIPE",
      "ENOTCONN",
      "ETIMEDOUT",
      "canceled",
      "closed",
      "closed_pipe",
      "unexpected_eof",
      "eof",
    ]),
  ),
};
export const publicationFailureDiagnosticSchema = z.strictObject(publicationFailureFields);
export type PublicationFailureDiagnostic = Readonly<
  z.infer<typeof publicationFailureDiagnosticSchema>
>;
