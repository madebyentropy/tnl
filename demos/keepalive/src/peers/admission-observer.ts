import type { AdmissionDecision, AdmissionSnapshot } from "./admission.ts";

// polls update only fixed-key counters. emit at most once per thirty seconds
// plus a final flush; observations cannot change the invitation decision.
export function admissionObserver(observe: (value: AdmissionSnapshot) => void) {
  const counts = new Map<AdmissionDecision["reason"], number>();
  let next = 0;
  let sequence = 0;
  let polls = 0;
  let last: AdmissionDecision | undefined;
  function flush(now: number) {
    if (last === undefined || counts.size === 0) return;
    const value = {
      at: now,
      sequence: ++sequence,
      polls,
      last,
      counts: [...counts].map(([reason, count]) => ({ reason, count })),
    };
    counts.clear();
    next = now + 30_000;
    try {
      observe(value);
    } catch {}
  }
  return {
    record(now: number, decision: AdmissionDecision) {
      polls = Math.min(Number.MAX_SAFE_INTEGER, polls + 1);
      last = decision;
      counts.set(
        decision.reason,
        Math.min(Number.MAX_SAFE_INTEGER, (counts.get(decision.reason) ?? 0) + 1),
      );
      if (now >= next) flush(now);
    },
    flush,
  };
}
