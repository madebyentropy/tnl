import * as z from "zod";
import { postQuantumProbeSchema } from "../fixtures/post-quantum.ts";
import { portableDiagnosticsSchema } from "../portable-integration/errors.ts";

// this descriptor is private test input, not browser-safe project metadata.
export const fixtureSchema = z.strictObject({
  version: z.literal(2),
  project: z.string().regex(/^[^/]+\/[^/]+$/),
  deployment: z.string().min(1),
  token: z.string().min(1),
  reference: z.string().regex(/^setup_[A-Za-z0-9]{22}$/),
  control_url: z.url(),
  control_dial_address: z.string().min(1),
  control_root_pem: z.string().min(1),
  relay_root_pem: z.string().min(1),
  service_root_pem: z.string().min(1),
  named_url: z.url(),
  restricted_url: z.url(),
  private_host: z.hostname(),
  publisher_alias_parent: z.hostname(),
  relays: z
    .array(
      z.strictObject({
        address: z.string().min(1),
        dial_address: z.string().min(1),
        tls_server_name: z.string().min(1),
      }),
    )
    .length(4),
  spki_pins: z.array(z.string().regex(/^[A-Za-z0-9+/]{43}=$/)).min(3),
  api_url: z.url().refine((value) => new URL(value).hostname === "localhost"),
  api_token: z.string().min(1),
  runner_certificate_pem: z.string().min(1),
  runner_private_key_pem: z.string().min(1),
  post_quantum_probe: postQuantumProbeSchema,
});
export type PublisherFixture = z.output<typeof fixtureSchema>;

export function appAuthorization(
  fixture: PublisherFixture,
  send = (request: Request) => fetch(request),
) {
  return {
    project: fixture.project,
    environment: fixture.deployment,
    controlUrl: fixture.control_url,
    reference: fixture.reference,
    async authorize(registration: string, signal: AbortSignal) {
      const response = await send(
        new Request(fixture.api_url + "/authorize", {
          method: "POST",
          body: registration,
          headers: { "Content-Type": "application/json", "X-Tnl-Fixture-Token": fixture.api_token },
          redirect: "manual",
          signal,
        }),
      );
      check(response.ok, `app authorization returned HTTP ${response.status}`);
      return response.text();
    },
  };
}

export class PublisherFixtureAssertion extends Error {}

const exitSchema = z.object({
  stop_requested: z.boolean(),
  publication: portableDiagnosticsSchema.element.nullable(),
  handler: portableDiagnosticsSchema.element.nullable(),
  allocation: portableDiagnosticsSchema.element.nullable(),
});

export function durablePublisherFailure(
  error: unknown,
  phase: "ready" | "start" | "stop" | "resume",
  exit: unknown,
) {
  const checked = exitSchema.safeParse(exit);
  return {
    phase,
    failures: publisherFailures(error, phase).slice(0, 8),
    exit: checked.success ? checked.data : null,
  };
}

export function check(value: unknown, message: string): asserts value {
  if (!value) throw new PublisherFixtureAssertion(message);
}

export function publisherFailures(error: unknown, phase: string, depth = 0): unknown[] {
  if (depth < 4 && error instanceof AggregateError)
    return error.errors
      .slice(0, 16)
      .flatMap((cause: unknown) => publisherFailures(cause, phase, depth + 1));
  if (error instanceof PublisherFixtureAssertion)
    return [{ phase, code: "fixture.assertion_failed", detail: error.message }];
  if (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    typeof error.code === "string" &&
    /^sdk\.[a-z_]+$/.test(error.code)
  )
    return [{ phase, code: error.code }];
  if (error instanceof Error && (error.name === "AbortError" || error.name === "TimeoutError"))
    return [{ phase, code: error.name }];
  if (error instanceof TypeError) return [{ phase, code: "TypeError" }];
  if (error instanceof RangeError) return [{ phase, code: "RangeError" }];
  return [{ phase, code: "fixture.operation_failed" }];
}

export const observationSchema = z.strictObject({
  publisher_identity_id: z.string(),
  latest_run_closed: z.boolean(),
  service_id: z.string().min(1),
  service_run_id: z.string(),
  run_number: z.number().int().nonnegative(),
  active_runs: z.number().int().nonnegative(),
  deleted: z.boolean(),
  orders: z.number().int().nonnegative(),
  status: z.number().int().nonnegative(),
  body: z.string(),
  certificate_sha256: z.string(),
  supplied_sha256: z.string(),
  publisher_runtime: z.string(),
});
export type Observation = z.output<typeof observationSchema>;

export async function fixtureCall(
  fixture: PublisherFixture,
  route:
    | "/observe"
    | "/exercise"
    | "/continuity"
    | "/drain"
    | "/unavailable"
    | "/state"
    | "/await-restartable",
  url: string,
  fetcher: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response> = globalThis.fetch,
): Promise<Observation> {
  const response = await fetcher(fixture.api_url + route, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Tnl-Fixture-Token": fixture.api_token },
    body: JSON.stringify({ url }),
    // the four-repair scenario and restart wait share the fixture's 150s budget.
    signal: AbortSignal.timeout(
      route === "/await-restartable" || route === "/continuity" ? 160_000 : 45_000,
    ),
  });
  check(response.ok, `publisher fixture ${route} returned HTTP ${response.status}`);
  return observationSchema.parse(await response.json());
}
