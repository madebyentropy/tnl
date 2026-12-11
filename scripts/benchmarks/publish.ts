import { readFile } from "node:fs/promises";
import { z } from "zod";

import { publishBenchmarkHistory } from "./publication.ts";

const path = z.string().min(1).parse(process.argv[2]);
await publishBenchmarkHistory(JSON.parse(await readFile(path, "utf8")), {
  repository: process.env.GITHUB_REPOSITORY,
  token: process.env.GH_TOKEN,
  sha: process.env.GITHUB_SHA,
  ref: process.env.GITHUB_REF,
  event: process.env.GITHUB_EVENT_NAME,
});
console.log("Published benchmark history.");
