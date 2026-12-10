import path from "node:path";
import { parseArgs } from "node:util";
import { buildEdge, edgeConfiguration, preserveEdgeRelease } from "./edge-build.ts";

const { values } = parseArgs({
  options: {
    manifest: { type: "string" },
    assets: { type: "string" },
    "publisher-revision": { type: "string" },
    "sdk-directory": { type: "string" },
    output: { type: "string" },
  },
});
const publisherRevision = values["publisher-revision"];
if (
  !values.manifest ||
  !values.assets ||
  !values.output ||
  !values["sdk-directory"] ||
  !publisherRevision ||
  !/^[a-f0-9]{40}$/.test(publisherRevision)
)
  throw new Error(
    "pass --manifest, --assets, --publisher-revision, --sdk-directory and a fresh --output",
  );
const output = path.resolve(values.output);
const release = await preserveEdgeRelease({
  manifest: path.resolve(values.manifest),
  assets: path.resolve(values.assets),
  publisherRevision,
  output,
});
await buildEdge(release, path.join(output, "worker.mjs"), path.resolve(values["sdk-directory"]));
const configuration = await edgeConfiguration(output);
console.log(JSON.stringify({ releaseID: release.id, publisherRevision, configuration }));
