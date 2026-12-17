import { TnlError } from "../../errors.js";
import type { TnlClientFactory, TnlClientOptions } from "../../project.js";
import { cancellable, shutdownBudget } from "./cancellation.js";
import type { Handoff } from "./handoff.js";

type Entry<Client> = {
  readonly created: Promise<Client>;
  cleanup?: Promise<void>;
  draining?: boolean;
  settled?: boolean;
  failure?: { readonly cause: unknown };
};

// native selects the exact binding; this cache owns only ordinary driver values.
// expiry is deliberately absent from its key: native owns renewable authority.
export function clientFactory<Connection, Client>(
  acquire: (closedError: TnlError) => Promise<{
    readonly key: string;
    readonly connection: Connection;
    readonly handoff?: Handoff;
  }>,
  options: TnlClientOptions<Connection, Client>,
  parent?: () => number | undefined,
): TnlClientFactory<Client> {
  if (
    typeof options?.create !== "function" ||
    typeof options.close !== "function" ||
    (options.drain !== undefined && typeof options.drain !== "function")
  )
    throw new TnlError("sdk.configuration_invalid");
  const entries = new Map<string, Entry<Client>>();
  const sequences = new Map<string, number>();
  const pending = new Set<Promise<Client>>();
  const closedError = new TnlError("sdk.client_closed");
  let closed = false;
  let closing: Promise<void> | undefined;
  let until: number | undefined;
  const lifetime = new AbortController();
  const shutdown = new AbortController();

  function cleanup(
    key: string,
    entry: Entry<Client>,
    drain?: (value: Client) => void | PromiseLike<void>,
  ) {
    delete entry.failure;
    entry.settled = false;
    entry.draining = drain !== undefined;
    entry.cleanup = entry.created
      .then(async (value) => {
        if (drain !== undefined) await drain(value);
        else await options.close(value);
        if (entries.get(key) === entry) entries.delete(key);
      })
      .then(
        () => {
          entry.settled = true;
        },
        (cause: unknown) => {
          entry.settled = true;
          entry.failure = { cause };
          throw cause;
        },
      );
    void entry.cleanup.catch(() => {});
    return entry.cleanup;
  }

  const get = (): Promise<Client> => {
    if (closed) return Promise.reject(closedError);
    // register before invoking acquisition or application callbacks. close joins
    // every admitted getter, including one still waiting for native selection.
    const operation = Promise.resolve().then(async () => {
      if (closed) throw closedError;
      const binding = await acquire(closedError);
      if (closed) throw closedError;
      // another request may select a different identity and later return to
      // this one. only a withdrawal on this exact transport retires a pool.
      const previous = sequences.get(binding.key) ?? 0;
      const sequence = binding.handoff?.sequence ?? 0;
      if (sequence < previous) throw new TnlError("sdk.connection_unavailable");
      if (binding.handoff && sequence > previous) {
        sequences.set(binding.key, sequence);
        const oldKey = JSON.stringify([binding.key, previous]);
        const old = entries.get(oldKey);
        const { drain_until } = binding.handoff;
        if (old && options.drain) {
          const drain = options.drain;
          cleanup(oldKey, old, (client) => drain(client, new Date(drain_until), shutdown.signal));
        }
      }
      const key = JSON.stringify([binding.key, sequence]);
      let entry = entries.get(key);
      if (entry === undefined) {
        const created: Promise<Client> = Promise.resolve().then(async () => {
          if (closed) throw closedError;
          return options.create(binding.connection);
        });
        entry = { created };
        const selected = entry;
        entries.set(key, selected);
        void created.catch(() => {
          if (!closed && entries.get(key) === selected) entries.delete(key);
        });
      }
      const value = await cancellable(lifetime.signal, () => entry.created);
      if (closed) throw closedError;
      if (sequence !== (sequences.get(binding.key) ?? 0))
        throw new TnlError("sdk.connection_unavailable");
      return value;
    });
    pending.add(operation);
    void operation.then(
      () => pending.delete(operation),
      () => pending.delete(operation),
    );
    return operation;
  };

  return Object.assign(get, {
    close(): Promise<void> {
      closed = true;
      if (closing !== undefined) return closing;
      shutdown.abort(closedError);
      const budget = shutdownBudget(Math.min(until ?? Infinity, parent?.() ?? Infinity));
      until = budget.until;
      const interrupt = () => lifetime.abort(budget.signal.reason);
      budget.signal.addEventListener("abort", interrupt, { once: true });
      if (budget.signal.aborted) interrupt();
      const attempt = (async () => {
        // every retained client starts cleanup independently. the budget bounds
        // our wait, not ownership of a late value or an in-flight close callback.
        const retained = [...entries];
        const cleanups = retained.map(([key, entry]) => {
          if (
            entry.cleanup === undefined ||
            (!entry.draining && entry.failure !== undefined && !budget.signal.aborted)
          )
            return cleanup(key, entry);
          // report a failed drain once before a later close retries cleanup.
          entry.draining = false;
          return entry.cleanup;
        });
        const joining = Promise.allSettled([...pending, ...cleanups]);
        const failures: unknown[] = [];
        try {
          const results =
            pending.size === 0 && retained.every(([, entry]) => entry.settled)
              ? await joining
              : await cancellable(budget.signal, () => joining);
          for (const result of results)
            if (result.status === "rejected" && result.reason !== closedError)
              failures.push(result.reason);
        } catch (cause) {
          failures.push(cause);
          for (const [, entry] of retained)
            if (entry.failure !== undefined) failures.push(entry.failure.cause);
        }
        const unique = [...new Set(failures)];
        if (unique.length === 1) throw unique[0];
        if (unique.length > 1) throw new AggregateError(unique, "client cleanup failed");
      })().finally(() => {
        budget.signal.removeEventListener("abort", interrupt);
        budget.finish();
      });
      closing = attempt;
      void attempt.then(
        () => {
          if (closing === attempt) closing = undefined;
        },
        () => {
          if (closing === attempt) closing = undefined;
        },
      );
      return attempt;
    },
  });
}
