# Deploy Keepalive

## Pair the signing host

Create the team's `keepalive` host integration. On the machine that will
sign browser registrations, run:

```sh
tnl publisher pair keepalive --team keepalive
```

Approve the displayed fingerprint. From `demos/keepalive`, run
`tnl push prod --team keepalive`. Keep this environment dedicated to
Keepalive: the host authorizes every HTTP app binding in it.

Set `AUTHORIZER_TOKEN` to the same random base64url secret (32–128
characters) on the signing host and in the Worker's secrets. Run the
authorizer as the paired user from the repository root, with `PROJECT`
set to the `TEAM/PROJECT` selector in `wrangler.jsonc`:

```sh
mise exec -- go run ./demos/keepalive/authorizer -project "$PROJECT"
```

Forward the HTTPS `POST /authorize` path to `127.0.0.1:8091`. Set the
Worker's `AUTHORIZER_ORIGIN` to that HTTPS origin and `INSTALLATION_REFERENCE`
to the printed reference. Check that `CONTROL_URL` and `PROJECT` match
the host's startup line. Set these bindings in the deployment configuration
before deploying. Keep the installation key on the signing host.

## Deploy the Worker

From the repository root:

```sh
mise exec -- task js:keepalive:deploy
```

This builds the site and deploys it directly to `keepthisalive.com` and
`start.keepthisalive.com`.

If the fleet is empty, open [start.keepthisalive.com](https://start.keepthisalive.com)
and click **start hosting**. Use the same Chrome profile to reuse the seed's
certificate. Check the live site at [keepthisalive.com](https://keepthisalive.com).

The Worker only serves files from hosts on its own release. After a deploy or
rollback, start a fresh tab from the matching start page if no matching host is
serving. An old hosting tab cannot seed a different release.

## Restart the signing host

The Worker checks the empty fleet or a donor invitation. The host records
the admitted process key, release, origin, inviter and deadline in memory.
It must recognize that turn to sign each renewal. Run one authorizer per
fleet. A restart loses those admissions; start a new turn from the start
page once the old fleet stops serving. Use `tnl integration publishers
keepalive --team keepalive` to check the live processes.

To rotate `AUTHORIZER_TOKEN`, update the Worker secret and restart the
authorizer with the matching value. Plan for the same restart procedure.

## Load tests

The worker configuration enables persisted invocation logs and automatic fetch
traces at full sampling. Apply it before a run; a config edit alone does not turn
on production logging. Record the deployed worker version and browser manifest,
and leave the deployment unchanged during that run. Logs and traces incur
Cloudflare storage and ingestion usage; platform sampling or limits can still
omit observations.

Each `keepalive_read` record is a structured object with the release ID,
request ID, validated Cloudflare ray ID, observed colo and request start time.
Its bounded attempt list retains header/body stage, result, timing, safe causes,
and available native run/visitor IDs. Match `X-Keepalive-Request` from a reader
failure to that record, then use its native IDs in ingress, relay and publisher
logs. Missing IDs stay unknown. Direct publisher-alias probes bypass this worker.

These read records exclude request headers, bodies, cookies and error messages.
Query strings are redacted from platform logs and traces. Cloudflare's own
diagnostics still include request metadata, which can include client IP
addresses, and exception details; automatic header redaction is not a guarantee
that arbitrary fields are safe.
The edge bundle's source maps are uploaded for exception stacks, outside the
public site assets.

To build only the edge while keeping a qualified browser release unchanged:

```sh
mise exec -- node demos/keepalive/scripts/build-edge.ts \
  --manifest /private/rc10/release.json --assets /private/rc10/site \
  --publisher-revision "$PUBLISHER_COMMIT" \
  --sdk-directory /private/rc10/sdk-dist --output /private/new-edge-build
```

Use the retained SDK build from the same pinned release. The output directory
must be new. The build verifies every manifest asset and the publisher WASM's
clean embedded commit, copies the site and unchanged bootstrap document, and
bundles only the edge. It does not rebuild the page, publisher worker or WASM.
After reviewing the generated configuration and a Wrangler dry-run, deploy with
`mise exec -- wrangler deploy --config /private/new-edge-build/wrangler.json`.
Recheck both deployed manifests and browser asset hashes afterward. Verify an
actual stored diagnostic query before relying on persistence for a new run;
live tail alone does not prove historical access.

The page shows the HTML response's ingress, relay, and transport path using
navigation response metadata. Missing observations stay unknown. This does not
send a separate diagnostic request or change the pinned HTML bytes.
The production deployment sets `http.exposePath: true` so anonymous readers
receive tnl's full response-path headers. Apply that configuration and restart
the publishers after upgrading control and publisher binaries.

Use the regular production fleet for approved load tests. Start hosts at
`https://start.keepthisalive.com`; readers load `https://keepthisalive.com`
or an exact active publisher URL under `publishers.site.prod.hosts.keepthisalive.com`.
Loading the static start page alone does not exercise tnl forwarding.
Use a separate backend for saturation or server-process fault tests.
See [load checks](tests/readme.md#reader-and-connection-load).
The separate [regional reader campaign](tests/readme.md#regional-production-reader-campaign)
requires a reviewed aggregate workload, running infrastructure observation,
and an explicit production opt-in. It does not authorize saturation or server
fault injection.

A canceled HTTP/2 request can leave its connection's admission running. The
next request must use that decision, even after the setup deadline passes.
A missing `connection.open` audit event alone does not prove admission failed:
the request waiting to report it may have been canceled. A failed connection
decision closes the connection after its response; canceling one request does
not close its siblings.

To check certificate reuse on an explicitly approved empty production fleet,
run from the repo root:

```sh
mise exec -- task js:keepalive:restart \
  RELEASE="$(jq -er .id demos/keepalive/dist/release.json)" \
  PROFILE_DIR="$HOME/Library/Application Support/keepalive-tests" \
  APPROVE_PRODUCTION_LIFECYCLE=1
```

The test reopens the seed's Chrome profile and invites a fresh browser. Both
must serve the pinned bytes with the same certificate and no new issuance
requests. Keep the seed profile private; it holds the publisher's keys.

A volunteer must copy its inviter's certificate before starting a publisher.
If that transfer fails, the tab releases the invitation and reports a certificate
copy failure; it does not fall back to a new issuance. Bootstrap and renewal of a
successfully inherited certificate still use the normal certificate policy.
