# Deploy Keepalive

From the repository root:

```sh
mise exec -- task js:keepalive:deploy
```

This builds the site and deploys it directly to `keepthisalive.com` and
`start.keepthisalive.com`. Wrangler uses the production deployment ID in
`wrangler.jsonc` and keeps the existing Worker secret.

If the fleet is empty, open [start.keepthisalive.com](https://start.keepthisalive.com)
and click **start hosting**. Use the same Chrome profile to reuse the seed's
certificate. Check the live site at [keepthisalive.com](https://keepthisalive.com).

The Worker only serves files from hosts on its own release. After a deploy or
rollback, start a fresh tab from the matching start page if no matching host is
serving. An old hosting tab cannot seed a different release.

## Rotate the Worker credential

From `demos/keepalive`, use the following commands. The credential
can enroll browsers for one service on one deployment. It expires after 30
days; rotate around day 25. Keep the name and request ID for retries.

```sh
name="keepalive-prod-$(date -u +%Y%m%d%H%M%S)"
request_id=$(uuidgen)
(
  set -eu
  set +x
  deployment=$(tnl deployment show prod --team keepalive --output json | jq -er .id)
  secret=$(tnl auth credential create "$name" --team keepalive \
    --deployment-id "$deployment" --manage production \
    --expires-in 720h --idempotency-key "$request_id")
  printf '%s' "$secret" | mise exec -- wrangler secret put DEPLOYMENT_CREDENTIAL --config wrangler.jsonc
)
```

Once a new volunteer enrolls and serves, revoke the old Worker identity with
`tnl publisher revoke OLD_PUBLISHER_ID --team keepalive`.

## Load tests

The page shows the HTML response's ingress, relay, and transport path using
navigation response metadata. Missing observations stay unknown. This does not
send a separate diagnostic request or change the pinned HTML bytes.
The production deployment sets `http.exposePath: true` so anonymous readers
receive tnl's full response-path headers. Apply that configuration and restart
the publishers after upgrading control and publisher binaries.

Use the regular production fleet for approved load tests. Start hosts at
`https://start.keepthisalive.com`; readers load `https://keepthisalive.com`
or an exact active publisher URL under `prod.hosts.keepthisalive.com`.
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
