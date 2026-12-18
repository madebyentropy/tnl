import {
  INVITATION_PATH,
  READY_HEADER,
  credentialRequest,
  hostEvidence,
  hostingConfig,
} from "../enrollment.ts";
import { httpsOriginSchema } from "../peers/host.ts";
import { STARTUP_MS, turnLength } from "../policy.ts";
import { readJSON } from "../release.ts";
import {
  HTTPFailure,
  noReachableHost,
  PEER_DISCOVERY_MS,
  request as sendRequest,
  retryOnce,
  requireStatus,
} from "../network.ts";

export type CredentialBindings = {
  START_HOST: string;
  SITE_ORIGIN: string;
  CONTROL_URL: string;
  PROJECT?: string;
  INSTALLATION_REFERENCE?: string;
  AUTHORIZER_ORIGIN?: string;
  AUTHORIZER_TOKEN?: string;
};

export function hosting(env: CredentialBindings) {
  const config = hostingConfig.safeParse({
    controlURL: env.CONTROL_URL,
    project: env.PROJECT,
    reference: env.INSTALLATION_REFERENCE,
    siteOrigin: env.SITE_ORIGIN,
    startHost: env.START_HOST,
  });
  const backend = httpsOriginSchema.safeParse(env.AUTHORIZER_ORIGIN);
  if (
    !config.success ||
    !backend.success ||
    !env.AUTHORIZER_TOKEN ||
    !/^[A-Za-z0-9_-]{32,128}$/.test(env.AUTHORIZER_TOKEN)
  )
    return;
  return { config: config.data, backend: backend.data, token: env.AUTHORIZER_TOKEN };
}

export async function credentials(
  request: Request,
  releaseID: string,
  env: CredentialBindings,
  peers: (signal: AbortSignal) => Response | Promise<Response>,
) {
  const { origin } = new URL(request.url);
  const headers = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
  if (
    request.method !== "POST" ||
    (origin !== env.SITE_ORIGIN && origin !== `https://${env.START_HOST}`) ||
    request.headers.get("Origin") !== origin ||
    request.headers.get("Content-Type") !== "application/json"
  ) {
    return new Response(null, { status: 403, headers });
  }
  const signal = AbortSignal.any([request.signal, AbortSignal.timeout(PEER_DISCOVERY_MS + 8_000)]);
  const bodyDeadline = AbortSignal.any([signal, AbortSignal.timeout(3_000)]);
  const body = credentialRequest.safeParse(
    await readJSON(new Response(request.body), 20_480, bodyDeadline).catch(() => undefined),
  );
  if (!body.success || body.data.releaseID !== releaseID) {
    return new Response(null, { status: 400, headers });
  }
  const host = hosting(env);
  if (!host) {
    return new Response(null, { status: 503, headers });
  }
  try {
    if (body.data.bootstrap && new URL(origin).hostname !== env.START_HOST)
      return new Response(null, { status: 403, headers });
    // the donor confirms its own invitation. only the separate restart origin
    // may seed an empty site without a donor.
    if (!body.data.renewal && body.data.bootstrap) {
      const check = await peers(signal);
      await check.body?.cancel();
      if (!noReachableHost(check))
        return new Response(null, { status: check.status === 503 ? 503 : 403, headers });
    } else if (!body.data.renewal && !body.data.bootstrap) {
      const url = new URL(INVITATION_PATH, body.data.inviter);
      const confirmed = await retryOnce(signal, async () => {
        const attempt = AbortSignal.any([signal, AbortSignal.timeout(4_000)]);
        const check = await sendRequest(url, {
          headers: { [READY_HEADER]: body.data.requestID, "X-Keepalive-Release": releaseID },
          signal: attempt,
        }).catch((error: unknown) => {
          if (!signal.aborted)
            console.warn("keepalive invitation check", attempt.aborted ? "timeout" : "transport");
          throw error;
        });
        await check.body?.cancel();
        if (check.status === 204) return true;
        // the outer response must not reveal the inviter's upstream failure.
        console.warn("keepalive invitation check", check.status);
        if (check.status === 408 || check.status === 429 || check.status >= 500) {
          // cloudflare can answer for an unreachable origin before its handler runs.
          const status = check.status >= 520 && check.status <= 524 ? 502 : check.status;
          throw new HTTPFailure(status, check.headers.get("Retry-After") ?? undefined);
        }
        return false;
      });
      if (!confirmed) return new Response(null, { status: 403, headers });
    }
    // the paired host admits one signed key per invitation. renewals can
    // only use that key and the original turn deadline, even after donor exit.
    const result = await sendRequest(new URL("/authorize", host.backend), {
      method: "POST",
      headers: { Authorization: `Bearer ${host.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        ...body.data,
        origin,
        durationMS: STARTUP_MS + turnLength(body.data.bootstrap),
      }),
      signal,
    });
    if (result.status === 403) {
      await result.body?.cancel();
      return new Response(null, { status: 403, headers });
    }
    const evidence = hostEvidence.parse(
      await readJSON(await requireStatus(result), 16_384, signal),
    );
    return Response.json(evidence, { headers });
  } catch {
    return new Response(null, { status: 503, headers });
  }
}
