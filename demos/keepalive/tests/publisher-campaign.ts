import { setTimeout as delay } from "node:timers/promises";

// reserve synchronously, counting both live publishers and pending starts.
// each free worker refills immediately; one slow invitation cannot hold a batch.
// the owner releases reservations and joins browser cleanup inside start.
export async function recruitPublishers<T>({
  concurrency,
  signal,
  reserve,
  start,
  failed,
  sleep = (ms, lifetime) => delay(ms, undefined, { signal: lifetime }),
}: {
  concurrency: number;
  signal: AbortSignal;
  reserve: () => T | undefined;
  start: (reservation: T, signal: AbortSignal) => Promise<void>;
  failed: (cause: unknown, reservation: T) => void;
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}) {
  if (!Number.isSafeInteger(concurrency) || concurrency < 1 || concurrency > 64)
    throw new Error("invalid publisher recruitment concurrency");
  const stopped = new AbortController();
  const lifetime = AbortSignal.any([signal, stopped.signal]);
  const results = await Promise.allSettled(
    Array.from({ length: concurrency }, async () => {
      try {
        while (!lifetime.aborted) {
          const reservation = reserve();
          if (reservation !== undefined) {
            try {
              await start(reservation, lifetime);
              continue;
            } catch (cause) {
              if (!lifetime.aborted) failed(cause, reservation);
            }
          }
          await sleep(250, lifetime).catch((cause: unknown) => {
            if (!lifetime.aborted) throw cause;
          });
        }
      } catch (cause) {
        stopped.abort(cause);
        throw cause;
      }
    }),
  );
  const errors = results.flatMap((result) => (result.status === "rejected" ? [result.reason] : []));
  if (errors.length) throw new AggregateError(errors, "publisher recruitment owner failed");
}

// the independent demo includes its application HTML and scripts. run deletion
// and fleet replies have a smaller bound; both still use the aggregate budget.
export function publisherCleanupResponseLimit(url: URL, uptimeOrigin: string) {
  return url.origin === uptimeOrigin ? 256 * 1024 : 64 * 1024;
}
