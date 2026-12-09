import { expect, test, vi } from "vitest";
import { peerServer } from "../src/peers/http.ts";
import { ConfirmationFailure } from "../src/peers/confirmation.ts";
import { HOST_PARENT } from "../src/peers/host.ts";
import { safeCauses } from "../src/diagnostics.ts";

test.each(["transport", "status", "decode", "validate", "reverse_proof"] as const)(
  "retains the %s confirmation alternative without guessing a closure initiator",
  async (stage) => {
    const release = "a".repeat(64);
    const host = (label: string) => ({
      origin: `https://p-${label.repeat(26)}.${HOST_PARENT}`,
      publisherID: `pub_${label.repeat(22)}`,
      runID: `srun_${label.repeat(22)}`,
      runNumber: "1",
    });
    const lifetime = new AbortController();
    const original = new Error("private transport cause");
    const fetch = vi.fn(async () => {
      if (stage === "transport") throw original;
      if (stage === "status") return new Response(null, { status: 403 });
      if (stage === "reverse_proof")
        return new Response(null, {
          status: 503,
          headers: { "X-Keepalive-Confirmation-Stage": "reverse_proof", "Retry-After": "10" },
        });
      return new Response(stage === "decode" ? "private invalid response" : "{}");
    });
    vi.stubGlobal("fetch", fetch);
    const peers = peerServer(release, [], async () => new Response(), lifetime.signal);
    try {
      const error = await peers
        .start(
          host("b"),
          Date.now(),
          host("a"),
          crypto.randomUUID(),
          () => {},
          () => false,
        )
        .catch((value: unknown) => value);
      expect(error).toBeInstanceOf(ConfirmationFailure);
      expect(error).toMatchObject({ stage, code: "keepalive.confirmation", retryable: false });
      if (stage === "transport") expect((error as Error).cause).toBe(original);
      expect(fetch).toHaveBeenCalledTimes(1);
      expect(JSON.stringify(safeCauses(error))).not.toContain("private");
    } finally {
      lifetime.abort();
      await peers.stop();
      vi.unstubAllGlobals();
    }
  },
);
