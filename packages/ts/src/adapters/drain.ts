// wait for borrowed sessions to return, unless shutdown or the publisher's
// cutoff wins. the adapter still owns closing and joining the actual sockets.
export async function waitForRelease(
  released: Promise<void>,
  deadline: Date,
  signal?: AbortSignal,
): Promise<void> {
  const remaining = deadline.getTime() - Date.now();
  if (remaining <= 0 || signal?.aborted) return;
  const stop = Promise.withResolvers<void>();
  const interrupt = () => stop.resolve();
  const timer = setTimeout(interrupt, remaining);
  signal?.addEventListener("abort", interrupt, { once: true });
  try {
    await Promise.race([released, stop.promise]);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", interrupt);
  }
}
