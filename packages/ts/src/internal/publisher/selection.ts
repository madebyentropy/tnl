import * as z from "zod";
import { serviceNameSchema } from "../values.js";

export const publisherProjectSchema = z
  .string()
  .regex(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\/[a-z][a-z0-9-]{0,62}$/);
export const publisherEnvironmentSchema = serviceNameSchema.refine((name) => name !== "local");
