import { TnlError } from "../errors.js";
import {
  publicationDiagnosticSchema,
  type PublicationDiagnostic,
  type PublicationFailureDiagnostic,
} from "./publication_diagnostic.js";
export {
  publicationFailureDiagnosticSchema,
  publicationDiagnosticSchema,
} from "./publication_diagnostic.js";
export type { PublicationDiagnostic } from "./publication_diagnostic.js";
export type PublicationDiagnosticObserver = (event: PublicationDiagnostic) => void | Promise<void>;

export class PublicationError extends TnlError {
  readonly diagnostic: PublicationFailureDiagnostic;
  readonly failureID: string;
  constructor(
    code: ConstructorParameters<typeof TnlError>[0],
    failureID: string,
    diagnostic: PublicationFailureDiagnostic,
  ) {
    super(code);
    this.failureID = failureID;
    this.diagnostic = Object.freeze(diagnostic);
  }
}

// a portable observer is optional and observation-only. never await application
// callbacks from Go or let their errors escape into publication ownership.
export function publicationDiagnosticReceiver(observer: PublicationDiagnosticObserver | undefined) {
  const queue: PublicationDiagnostic[] = [];
  let scheduled = false;
  let suppressed = 0;
  return (wire: unknown): void => {
    if (observer === undefined || typeof wire !== "string" || wire.length > 4096) return;
    let value: unknown;
    try {
      value = JSON.parse(wire);
    } catch {
      return;
    }
    const parsed = publicationDiagnosticSchema.safeParse(value);
    if (!parsed.success) return;
    if (queue.length === 32) {
      suppressed++;
      if (
        !["closed", "completed", "run_joined"].includes(parsed.data.phase) &&
        !(parsed.data.phase === "audit" && parsed.data.audit !== undefined)
      )
        return;
      // a full visitor burst cannot erase the joined publication result.
      queue.shift();
    }
    queue.push(parsed.data);
    if (scheduled) return;
    scheduled = true;
    queueMicrotask(() => {
      scheduled = false;
      const events = queue.splice(0);
      const dropped = suppressed;
      suppressed = 0;
      for (const [index, event] of events.entries()) {
        try {
          void Promise.resolve(
            observer(
              Object.freeze({
                ...event,
                suppressed: event.suppressed + (index === 0 ? dropped : 0),
                ...(event.audit === undefined
                  ? {}
                  : {
                      audit: Object.freeze({
                        ...event.audit,
                        ...(event.audit.firstFailure === undefined
                          ? {}
                          : { firstFailure: Object.freeze(event.audit.firstFailure) }),
                        ...(event.audit.lastFailure === undefined
                          ? {}
                          : { lastFailure: Object.freeze(event.audit.lastFailure) }),
                        ...(event.audit.last === undefined
                          ? {}
                          : { last: Object.freeze(event.audit.last) }),
                      }),
                    }),
              }),
            ),
          ).catch(() => {});
        } catch {
          // a throwing observer cannot replace the run or cleanup result.
        }
      }
    });
  };
}
