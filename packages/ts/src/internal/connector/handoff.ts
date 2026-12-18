import * as z from "zod";

// a client can learn about a handoff after the old peer's deadline.
export const handoffSchema = z
  .strictObject({
    sequence: z.int().positive(),
    drain_until: z.iso.datetime({ offset: true }).transform(Date.parse),
  })
  .readonly();

export type Handoff = z.infer<typeof handoffSchema>;
