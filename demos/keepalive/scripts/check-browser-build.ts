import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { parseRelease } from "../src/release.ts";
import { fleet } from "../src/fleet.ts";
import {
  browserBuildExpectation,
  BrowserBuildError,
  browserBuildFailure,
  verifyBrowserBuild,
} from "../tests/browser-build.ts";

try {
  const { values } = parseArgs({
    options: {
      manifest: { type: "string" },
      release: { type: "string" },
      "publisher-revision": { type: "string" },
    },
  });
  const expected = browserBuildExpectation.parse({
    releaseID: values.release,
    publisherRevision: values["publisher-revision"],
  });
  if (!values.manifest) throw new BrowserBuildError("keepalive.browser_build_invalid");
  const release = await parseRelease(JSON.parse(readFileSync(values.manifest, "utf8")));
  for (const origin of [`https://${fleet.start}`, `https://${fleet.site}`])
    console.log(
      JSON.stringify(
        await verifyBrowserBuild(
          release,
          expected,
          origin,
          AbortSignal.timeout(30_000),
          fetch,
          `https://${fleet.start}`,
        ),
      ),
    );
} catch (cause) {
  console.error(JSON.stringify(browserBuildFailure(cause)));
  process.exitCode = 1;
}
