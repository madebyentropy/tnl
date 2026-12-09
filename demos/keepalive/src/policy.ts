const MINUTE_MS = 60_000;
export const HOST_TURN_MS = 15 * MINUTE_MS;
export const TURN_WARNING_MS = 5 * MINUTE_MS;
export const BOOTSTRAP_TURN_MS = 60 * MINUTE_MS;
export const INVITATION_ACK_MS = 15_000;
export const STARTUP_MS = 3 * MINUTE_MS;
export const STARTUP_MARGIN_MS = 2_000;
export const REPLACE_BEFORE_MS = STARTUP_MS + MINUTE_MS;
export const UPLOAD_BYTES = 1024 * 1024;
export const UPLOAD_MS = 5_000;
export const ADMISSION_WINDOW_MS = MINUTE_MS;
export const ADMISSION_DEMAND_MS = 30_000;

export function admissionBudget(hosts: number) {
  const growth = Math.max(4, Math.ceil(hosts / 10));
  return {
    starts: Math.min(hosts, growth + Math.ceil((hosts * ADMISSION_WINDOW_MS) / HOST_TURN_MS)),
    starting: Math.max(2, Math.ceil((hosts * STARTUP_MS) / HOST_TURN_MS) + Math.ceil(hosts / 10)),
  };
}

// the same roster rotates donors without a coordinator or new wire fields.
export function admissionPriority(publisherID: string, window: number) {
  let hash = 2166136261;
  for (const character of `${window}:${publisherID}`)
    hash = Math.imul(hash ^ character.charCodeAt(0), 16777619);
  return hash >>> 0;
}

export function startupDeadline(now: number, donorEndsAt = Infinity) {
  // leave time to release the invitation without extending the donor's turn.
  return Math.min(now + STARTUP_MS, donorEndsAt) - STARTUP_MARGIN_MS;
}

export function canInvite(now: number, donorEndsAt: number) {
  return donorEndsAt - now >= STARTUP_MS + STARTUP_MARGIN_MS;
}

export function turnLength(bootstrap: boolean) {
  return bootstrap ? BOOTSTRAP_TURN_MS : HOST_TURN_MS;
}

export function turnLabel(bootstrap: boolean) {
  const minutes = turnLength(bootstrap) / MINUTE_MS;
  return minutes === 60 ? "one hour" : `${minutes} minutes`;
}

export function hostTarget(tabs: number) {
  return Math.max(3, Math.ceil(tabs / 50));
}
