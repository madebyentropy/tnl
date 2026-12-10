import * as z from "zod";

export const pathSelectionSchema = z.enum(["auto", "prefer-direct"]);
export type PathSelection = z.output<typeof pathSelectionSchema>;
