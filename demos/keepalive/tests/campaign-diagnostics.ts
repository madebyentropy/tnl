import * as z from "zod/mini";
import type { Page } from "playwright";
import { hostUpdate } from "../src/hosting/messages.ts";
import { runIDSchema } from "../src/peers/host.ts";
import { publicationDiagnosticSchema } from "../../../packages/ts/dist/internal/publication_diagnostic.js";

const invitation = z.strictObject({
  donorRunID: runIDSchema,
  donorEndsAt: z.optional(z.int()),
  startupEndsAt: z.int(),
});

export function campaignDiagnostic(value: unknown) {
  const parsed = hostUpdate.safeParse(value);
  if (!parsed.success) return undefined;
  const message = parsed.data;
  if (message.type === "publisher_diagnostic") {
    let value: unknown;
    try {
      value = JSON.parse(message.diagnostic);
    } catch {
      return undefined;
    }
    const diagnostic = publicationDiagnosticSchema.safeParse(value);
    return diagnostic.success ? { ...message, diagnostic: diagnostic.data } : undefined;
  }
  return message.type === "peer_diagnostic" ||
    message.type === "admission_diagnostic" ||
    message.type === "retiring"
    ? message
    : undefined;
}

export function campaignTurnEvidence(value: {
  invitation?: unknown;
  publisherDiagnostic?: unknown;
}) {
  const selected = invitation.safeParse(value.invitation);
  const diagnostic = campaignDiagnostic(value.publisherDiagnostic);
  return {
    ...(selected.success ? { invitation: selected.data } : {}),
    ...(diagnostic === undefined ? {} : { publisherDiagnostic: diagnostic }),
  };
}

export async function captureCampaignDiagnostics(
  page: Page,
  observe: (event: NonNullable<ReturnType<typeof campaignDiagnostic>>) => void,
) {
  await page.exposeBinding("__keepaliveCampaignDiagnostic", (source, value: unknown) => {
    if (source.frame !== page.mainFrame()) return;
    const diagnostic = campaignDiagnostic(value);
    if (diagnostic !== undefined) observe(diagnostic);
  });
  await page.addInitScript(() => {
    const binding = (
      globalThis as unknown as {
        __keepaliveCampaignDiagnostic(value: unknown): Promise<void>;
      }
    ).__keepaliveCampaignDiagnostic;
    globalThis.addEventListener("keepalive diagnostic", (event) => {
      void binding((event as CustomEvent<unknown>).detail).catch(() => {});
    });
  });
}

// capture only approved readiness facts, not DOM text, HTML, input values or
// Playwright error messages that can contain addresses and private page state.
export function volunteerReadiness() {
  const button = [...document.querySelectorAll("button")].find((button) =>
    ["i'll keep it alive", "start hosting", "try again", "volunteer again", "host again"].includes(
      button.textContent?.trim() ?? "",
    ),
  );
  const raw = document.querySelector(".actions")?.getAttribute("data-status");
  return {
    documentState: document.readyState,
    visibility: document.visibilityState,
    online: navigator.onLine,
    readiness: ["pending", "error", "success", "paused"].includes(raw ?? "") ? raw : "unknown",
    buttonPresent: button !== undefined,
    buttonDisabled: button?.disabled ?? null,
    volunteered: performance.getEntriesByName("keepalive volunteered", "mark").length > 0,
    published: performance.getEntriesByName("keepalive published", "mark").length > 0,
  };
}
