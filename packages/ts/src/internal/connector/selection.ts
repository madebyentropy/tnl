import * as z from "zod";
import { TnlError } from "../../errors.js";

export interface ConnectOptions {
  /** require this live publisher for every acquisition, including reconnects. */
  readonly publisher?: string;
}

export const publisherSchema = z
  .string()
  .length(14)
  .regex(/^p-[a-z2-7]{12}$/);
const selection = z.strictObject({ publisher: publisherSchema.exactOptional() });

export function selectPublisher(options: ConnectOptions = {}, local = false) {
  const result = selection.safeParse(options);
  if (!result.success || (local && result.data.publisher !== undefined))
    throw new TnlError("sdk.configuration_invalid");
  return result.data.publisher;
}
