import { randomUUID } from "node:crypto";
import { HEARTBEAT_MS, TAB_LEASE_MS } from "../src/peers/presence.ts";
import type { Host } from "../src/peers/host.ts";

export type SyntheticLease = {
  tab: string;
  host: Host;
  nextAt: number;
  expiresAt: number;
  pending: boolean;
};

// these are protocol-load leases, not browser tabs. keep each UUID on one
// exact run until its old lease expires, so redistribution cannot multiply
// the audience estimate. leave space for real tabs in the 512-record host cap.
export class PublisherAudience {
  private readonly leases: SyntheticLease[] = [];
  private target = 0;

  setTarget(count: number) {
    if (!Number.isSafeInteger(count) || count < 0)
      throw new Error("invalid synthetic audience target");
    this.target = count;
  }

  next(hosts: readonly Host[], now: number): SyntheticLease | undefined {
    const current = new Set(hosts.map((host) => host.runID));
    const counts = new Map(hosts.map((host) => [host.runID, 0]));
    for (const lease of this.leases)
      if (current.has(lease.host.runID))
        counts.set(lease.host.runID, (counts.get(lease.host.runID) ?? 0) + 1);
    const available = () =>
      hosts.reduce<Host | undefined>((best, host) => {
        const count = counts.get(host.runID) ?? 0;
        return count < 400 && (best === undefined || count < (counts.get(best.runID) ?? 0))
          ? host
          : best;
      }, undefined);
    // excess leases expire naturally; shrinking the target never moves a UUID.
    for (const lease of this.leases.slice(0, this.target)) {
      if (lease.pending || lease.nextAt > now) continue;
      if (!current.has(lease.host.runID)) {
        if (lease.expiresAt > now) continue;
        const host = available();
        if (!host) continue;
        lease.host = host;
      }
      lease.pending = true;
      return lease;
    }
    if (this.leases.length >= this.target) return;
    const host = available();
    if (!host) return;
    const lease = { tab: randomUUID(), host, nextAt: now, expiresAt: 0, pending: true };
    this.leases.push(lease);
    return lease;
  }

  accepted(lease: SyntheticLease, now: number) {
    if (!this.leases.includes(lease) || !lease.pending)
      throw new Error("synthetic presence reply has no pending lease");
    lease.pending = false;
    lease.nextAt = now + HEARTBEAT_MS;
    lease.expiresAt = now + TAB_LEASE_MS;
  }

  // call only after joining presence requests and proving this owned run closed.
  // a closed run cannot count or refresh its old records.
  retired(runID: string) {
    const leases = this.leases.filter((lease) => lease.host.runID === runID);
    if (leases.some((lease) => lease.pending))
      throw new Error("join pending presence requests before retiring a run");
    for (const lease of leases) {
      lease.expiresAt = 0;
      lease.nextAt = 0;
    }
  }

  snapshot(now: number) {
    return {
      target: this.target,
      records: this.leases.length,
      live: this.leases.filter((lease) => lease.expiresAt > now).length,
      pending: this.leases.filter((lease) => lease.pending).length,
    };
  }
}
