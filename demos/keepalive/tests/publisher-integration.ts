import {
  publisher,
  publish,
  type Publication,
  type PublicationDiagnostic,
} from "@madebyentropy/tnl/browser";
import {
  appAuthorization,
  check,
  fixtureCall,
  fixtureSchema,
  publisherFailures,
} from "../../../packages/ts/test/portable-publisher-integration/fixture.ts";
import { installPublisherFixtureHost } from "../../../packages/ts/test/portable-publisher-integration/host.ts";
import {
  peerServer,
  checkUpload,
  readInviterCertificate,
  readPeers,
  waitForWork,
} from "../src/peers/http.ts";
import { parseHost, PEERS_PATH } from "../src/peers/host.ts";
import { parseMessage } from "../src/peers/gossip.ts";
import { READY_HEADER } from "../src/enrollment.ts";
import { chooseCertificate } from "../src/hosting/certificate.ts";
import { digest, readAssetResponse } from "../src/release.ts";
import { ADMISSION_WINDOW_MS, HOST_TURN_MS, startupDeadline } from "../src/policy.ts";
import { HTTPFailure, TransportFailure } from "../src/network.ts";
import { installPeerFixture } from "./peer-fixture.ts";
import {
  PATH_CHECK,
  observePath,
  parsePathObservation,
  type PathObservation,
} from "../src/path.ts";
export {
  startSuspensionHost,
  holdSuspensionBody,
  suspensionBodyState,
  stopSuspensionHost,
  startSuspensionProxy,
  suspensionSample,
  suspensionAttempts,
} from "./suspension-fixture.ts";

async function requirePublisherPath(
  signal: AbortSignal,
  read: (signal: AbortSignal) => Promise<PathObservation>,
) {
  const bounded = AbortSignal.any([signal, AbortSignal.timeout(15_000)]);
  for (;;) {
    bounded.throwIfAborted();
    const path = await read(bounded);
    const observed =
      path.accessPath === "public" &&
      path.ingressId !== null &&
      path.ingressRunId !== null &&
      path.publisherRTTMs !== null &&
      path.publisherRTTObservedAt !== null &&
      [path.toPublisher, path.fromPublisher].every(
        (direction) =>
          direction.delivery === "relay" &&
          direction.observedAt !== null &&
          direction.slot !== null &&
          direction.relayPublisherTransport === "wss" &&
          direction.relayPublisherRTTMs !== null &&
          direction.relayPublisherRTTObservedAt !== null &&
          (direction.ingressRelayTransport === "quic" ||
            direction.ingressRelayTransport === "wss") &&
          direction.ingressRelayRTTMs !== null &&
          direction.ingressRelayRTTObservedAt !== null,
      );
    if (observed) return;
    // retry the observable request until both independently measured directions
    // are present; an early response with unknown measurements is not a pass.
    await new Promise<void>((resolve) => setTimeout(resolve, 100));
  }
}

function classifyFailure(cause: unknown, phase: string): unknown[] {
  if (cause instanceof AggregateError)
    return cause.errors.flatMap((error: unknown) => classifyFailure(error, phase));
  if (cause instanceof HTTPFailure)
    return [{ phase, code: "fixture.peer_http_failed", status: cause.status }];
  if (cause instanceof TransportFailure) return [{ phase, code: "fixture.peer_transport_failed" }];
  return publisherFailures(cause, phase);
}

export async function smoke(input: unknown) {
  const fixture = fixtureSchema.parse(input);
  check(globalThis.isSecureContext, "Keepalive must run in a secure browser context");
  installPublisherFixtureHost(fixture);
  const peers = installPeerFixture(fixture);
  const peerStatuses = peers.statuses;
  const donorLife = new AbortController();
  const successorLife = new AbortController();
  const copied = Promise.withResolvers<void>();
  const releaseCopy = Promise.withResolvers<void>();
  const checking = Promise.withResolvers<void>();
  const releaseCheck = Promise.withResolvers<void>();
  const releaseDrain = Promise.withResolvers<void>();
  const bytes = new TextEncoder().encode("verified peer copy");
  const asset = { path: "/payload", size: bytes.length, sha256: await digest(bytes) };
  const releaseID = await digest(new TextEncoder().encode(JSON.stringify([asset])));
  const selection = appAuthorization(fixture);
  const donorOwner = await publisher(selection);
  const successorOwner = await publisher(selection).catch(async (error: unknown) => {
    await donorOwner.close();
    throw error;
  });
  let donor: Publication | undefined;
  let successor: Publication | undefined;
  const donorDiagnostics: PublicationDiagnostic[] = [];
  const splitResponse = (first: Uint8Array, last: Uint8Array, release: Promise<void>) => {
    let canceled = false;
    return new Response(
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(first);
          void release.then(() => {
            if (!canceled) {
              controller.enqueue(last);
              controller.close();
            }
          });
        },
        cancel() {
          canceled = true;
        },
      }),
    );
  };
  const donorPeers = peerServer(
    releaseID,
    [location.origin],
    async (request) => {
      const path = new URL(request.url).pathname;
      if (path === asset.path)
        return splitResponse(bytes.slice(0, 4), bytes.slice(4), releaseCopy.promise);
      if (path === "/drain")
        return splitResponse(
          new TextEncoder().encode("first\n"),
          new TextEncoder().encode("last\n"),
          releaseDrain.promise,
        );
      return new Response("keepalive-donor");
    },
    donorLife.signal,
    async () => donor?.exportCertificate(),
  );
  const successorPeers = peerServer(
    releaseID,
    [location.origin],
    async () => new Response("keepalive-successor"),
    successorLife.signal,
    async () => successor?.exportCertificate(),
  );
  let copying: Promise<Uint8Array<ArrayBuffer>> | undefined;
  let starting: Promise<void> | undefined;
  let stopping: Promise<void> | undefined;
  const operation = async () => {
    console.info("publisher fixture phase: keepalive-donor");
    donor = await publish(donorOwner, "exact", donorPeers.fetch, {
      signal: donorLife.signal,
      onDiagnostic: (diagnostic) => {
        donorDiagnostics.push(diagnostic);
      },
    });
    check(donor.publisherURL !== undefined, "donor omitted its exact address");
    const donorHost = parseHost({
      origin: donor.publisherURL,
      publisherID: donorOwner.publisherIdentityID,
      runID: donor.run?.serviceRunID,
      runNumber: donor.run?.runNumber,
    });
    check(donorHost !== undefined, "missing donor facts");
    const proof = await fixtureCall(fixture, "/observe", donor.publisherURL);
    check(proof.status === 200, "donor was not reachable by an independent visitor");
    const donorEndsAt = Date.now() + HOST_TURN_MS;
    // this handoff fixture starts with an established donor. admission timing
    // has separate virtual-time coverage; transport and drain use real time.
    await donorPeers.start(
      donorHost,
      Date.now() - ADMISSION_WINDOW_MS,
      undefined,
      undefined,
      () => {},
      () => true,
      { endsAt: donorEndsAt },
    );
    const challenge = crypto.randomUUID();
    const forgedHeaders = {
      "Tnl-Publisher-Transport": "quic",
      "Tnl-To-Publisher-Delivery": "direct",
      "Tnl-To-Publisher-Relay-Publisher-Transport": "quic",
      "Tnl-From-Publisher-Delivery": "direct",
      "Tnl-From-Publisher-Relay-Publisher-Transport": "quic",
      "Tnl-Service-Run-Id": "visitor-supplied",
      "Tnl-Ingress-Id": "visitor-supplied",
      "Tnl-Ingress-Run-Id": "visitor-supplied",
    };
    await requirePublisherPath(donorLife.signal, async (signal) => {
      const response = await fetch(`${donorHost.origin}${PATH_CHECK}?challenge=${challenge}`, {
        headers: forgedHeaders,
        signal,
      });
      const path = parsePathObservation(await response.json());
      check(
        response.ok &&
          path?.challenge === challenge &&
          path.runID === donorHost.runID &&
          path.releaseID === releaseID &&
          path.ingressId !== "visitor-supplied",
        "path check omitted the current publisher or trusted a visitor header",
      );
      return path;
    });
    await requirePublisherPath(donorLife.signal, async (signal) => {
      const response = await fetch(`${donorHost.origin}/`, { headers: forgedHeaders, signal });
      const path = observePath(response.headers, releaseID, donorHost.runID, crypto.randomUUID());
      check(
        response.ok &&
          (await response.text()) === "keepalive-donor" &&
          response.headers.get("Tnl-Service-Run-Id") === donorHost.runID &&
          response.headers.get("Tnl-Ingress-Id") !== "visitor-supplied" &&
          response.headers.get("Tnl-Publisher-Version") !== null,
        "HTML response omitted its real publisher path or changed the page bytes",
      );
      return path;
    });
    const invitation = await waitForWork(donorHost, donorLife.signal);
    check(
      invitation !== null && donorPeers.pendingHandoff,
      "donor did not hold the copy invitation",
    );
    const until = startupDeadline(Date.now(), donorEndsAt);
    const startup = AbortSignal.any([
      successorLife.signal,
      AbortSignal.timeout(until - Date.now()),
    ]);
    check(await checkUpload(donorHost, invitation, startup), "real publisher upload check failed");
    const inherited = await readInviterCertificate(donorHost, invitation, startup);
    const exported = await donor.exportCertificate();
    check(
      inherited.bundle.certificate.certificatePEM === exported.certificate.certificatePEM &&
        inherited.bundle.certificate.privateKeyPEM === exported.certificate.privateKeyPEM &&
        inherited.bundle.expiresAt === exported.expiresAt,
      "certificate handoff changed the donor's installed material",
    );
    copying = (async () =>
      readAssetResponse(
        asset,
        await fetch(donorHost.origin + asset.path, { signal: startup }),
        startup,
        () => copied.resolve(),
      ))();
    void copying.catch(() => {});
    await copied.promise;
    check(
      donorPeers.pendingHandoff && !donorPeers.replacementReady,
      "an unfinished copy counted as ready capacity",
    );
    check(
      (await fixtureCall(fixture, "/observe", donorHost.origin)).status === 200,
      "copying interrupted independent visitor traffic",
    );
    releaseCopy.resolve();
    check((await digest(await copying)) === asset.sha256, "peer copy did not match the release");
    const supplied = chooseCertificate(inherited, false, Date.now(), () => 1);
    check(supplied !== undefined, "fixture certificate cannot cover the replacement turn");
    console.info("publisher fixture phase: keepalive-successor");
    successor = await publish(
      successorOwner,
      "exact",
      async (request) => {
        if (
          request.method === "GET" &&
          new URL(request.url).pathname === PEERS_PATH &&
          request.headers.has(READY_HEADER)
        ) {
          checking.resolve();
          await releaseCheck.promise;
        }
        return successorPeers.fetch(request);
      },
      { signal: successorLife.signal, certificate: async () => supplied.certificate },
    );
    const successorHost = parseHost({
      origin: successor.publisherURL,
      publisherID: successorOwner.publisherIdentityID,
      runID: successor.run?.serviceRunID,
      runNumber: successor.run?.runNumber,
    });
    check(successorHost !== undefined, "missing successor run facts");
    const successorProof = await fixtureCall(fixture, "/observe", successorHost.origin);
    starting = successorPeers.start(
      successorHost,
      Date.now(),
      donorHost,
      invitation,
      () => {},
      () => false,
      { endsAt: Date.now() + 60_000, copyFrom: donorHost.runID },
    );
    void starting.catch(() => {});
    console.info("publisher fixture phase: keepalive-readiness-wait");
    await Promise.race([
      checking.promise,
      starting.then(() => {
        throw new Error("readiness completed without the fixture gate");
      }),
    ]);
    console.info("publisher fixture phase: keepalive-readiness-proof");
    check(
      !donorPeers.replacementReady && donorPeers.pendingHandoff,
      "donor retired before its exact-run readiness proof",
    );
    // inspect the donor's report at its owner while the real readiness request
    // is held. another network round trip must not consume that proof's budget.
    const beforeReady = parseMessage(
      await (await donorPeers.fetch(new Request(donorHost.origin + PEERS_PATH))).json(),
      releaseID,
      Date.now(),
    );
    check(
      beforeReady !== undefined &&
        !beforeReady.changes.some((peer) => peer.runID === successorHost.runID),
      "donor advertised an unverified successor",
    );
    releaseCheck.resolve();
    await starting;
    check(
      donorPeers.replacementReady && donorPeers.confirmingHandoff,
      "donor did not retain the confirmed handoff receipt",
    );
    check(
      successorProof.status === 200 &&
        proof.supplied_sha256 === "" &&
        proof.certificate_sha256 !== "" &&
        successorProof.supplied_sha256 === proof.certificate_sha256 &&
        successorProof.certificate_sha256 === proof.certificate_sha256 &&
        successorProof.orders === proof.orders &&
        successorHost.publisherID !== donorHost.publisherID &&
        successorHost.origin !== donorHost.origin,
      "successor did not serve the same leaf under its own publisher identity",
    );
    console.info("publisher fixture phase: keepalive-drain");
    const response = await fetch(donorHost.origin + "/drain");
    check(response.body !== null, "donor drain response has no body");
    const reader = response.body.getReader();
    check(
      new TextDecoder().decode((await reader.read()).value) === "first\n",
      "donor response did not stream before stop",
    );
    donorLife.abort();
    stopping = donor.close();
    void stopping.catch(() => {});
    const fence = AbortSignal.timeout(5_000);
    while ((await fixtureCall(fixture, "/unavailable", donorHost.origin)).status === 200)
      fence.throwIfAborted();
    releaseDrain.resolve();
    check(
      new TextDecoder().decode((await reader.read()).value) === "last\n" &&
        (await reader.read()).done,
      "donor stop truncated an accepted visitor",
    );
    reader.releaseLock();
    await stopping;
    const shutdown = donorDiagnostics.find((entry) => entry.phase === "shutdown_requested");
    const visitors = donorDiagnostics.find(
      (entry) => entry.phase === "visitors" && entry.result === "ok",
    );
    check(
      shutdown !== undefined &&
        visitors !== undefined &&
        shutdown.sequence < visitors.sequence &&
        shutdown.shutdownDeadlineMS !== undefined &&
        visitors.atUnixMS <= shutdown.shutdownDeadlineMS,
      "donor omitted its bounded, successful visitor-drain evidence",
    );
    await donorPeers.stop();
    check(
      (await fixtureCall(fixture, "/observe", successorHost.origin)).status === 200,
      "donor shutdown interrupted the ready successor",
    );
    const afterStop = await readPeers(successorHost.origin, releaseID, successorLife.signal);
    check(
      afterStop?.changes.some((peer) => peer.runID === donorHost.runID && peer.left),
      "successor did not receive the donor's final report",
    );
    return {
      actualGoWasm: true,
      verifiedPeerCopy: true,
      readinessBeforeAdvertisement: true,
      certificateCopied: true,
      donorDrain: true,
      independentVisitors: true,
      donorDiagnostics,
    };
  };
  const [result] = await Promise.allSettled([operation()]);
  releaseCopy.resolve();
  releaseCheck.resolve();
  releaseDrain.resolve();
  donorLife.abort();
  successorLife.abort();
  const cleanup = await Promise.allSettled([
    copying,
    starting,
    stopping,
    donorPeers.stop(),
    successorPeers.stop(),
    donorOwner.close(),
    successorOwner.close(),
  ]);
  peers.restore();
  const failures = [
    ...(result?.status === "rejected" ? [result.reason as unknown] : []),
    ...cleanup.flatMap((result) =>
      result.status === "rejected" ? [result.reason as unknown] : [],
    ),
  ];
  if (failures.length > 0) {
    const cause = new AggregateError(
      [...new Set(failures)],
      "Keepalive operation and joined cleanup failed",
    );
    throw new Error(
      JSON.stringify({
        failures: classifyFailure(cause, "keepalive"),
        peerStatuses,
      }),
      { cause },
    );
  }
  check(result?.status === "fulfilled", "Keepalive did not finish");
  return result.value;
}
