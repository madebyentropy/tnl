import { randomUUID } from "node:crypto";
import { TAB_LEASE_MS } from "../src/peers/presence.ts";
import type { Host } from "../src/peers/host.ts";

export type SyntheticLease = {
  tab: string;
  host: Host;
  expiresAt: number;
  acknowledgedUntil: number;
  pending: boolean;
  retired: boolean;
};

// these are protocol-load leases, not browser tabs. keep each UUID on one
// exact run until its old lease expires, so redistribution cannot multiply
// the audience estimate. leave space for real tabs in the 512-record host cap.
export class PublisherAudience {
  private readonly leases = new Map<number, SyntheticLease>();
  private target = 0;

  setTarget(count: number) {
    if (!Number.isSafeInteger(count) || count < 0)
      throw new Error("invalid synthetic audience target");
    this.target = count;
  }

  // the caller visits each fixed tab index once per heartbeat period. no
  // renewal queue, retry queue, or second pacing gate changes that schedule.
  next(hosts: readonly Host[], index: number, now: number): SyntheticLease | undefined {
    if (index >= this.target) return;
    let lease = this.leases.get(index);
    if (lease?.pending) return;
    const current = new Set(hosts.map((host) => host.runID));
    const counts = new Map(hosts.map((host) => [host.runID, 0]));
    for (const entry of this.leases.values())
      if (!entry.retired && current.has(entry.host.runID))
        counts.set(entry.host.runID, (counts.get(entry.host.runID) ?? 0) + 1);
    const available = () =>
      hosts.reduce<Host | undefined>((best, host) => {
        const count = counts.get(host.runID) ?? 0;
        return count < 400 && (best === undefined || count < (counts.get(best.runID) ?? 0))
          ? host
          : best;
      }, undefined);
    if (lease === undefined || lease.retired || !current.has(lease.host.runID)) {
      if (lease !== undefined && lease.expiresAt > now) return;
      const host = available();
      if (!host) return;
      if (lease === undefined) {
        lease = {
          tab: randomUUID(),
          host,
          expiresAt: 0,
          acknowledgedUntil: 0,
          pending: false,
          retired: false,
        };
        this.leases.set(index, lease);
      } else {
        lease.host = host;
        lease.acknowledgedUntil = 0;
        lease.retired = false;
      }
    }
    // even a lost reply may have refreshed the server's lease. include the
    // six-second request deadline before allowing an unconfirmed reassignment.
    lease.expiresAt = now + 6_000 + TAB_LEASE_MS;
    lease.pending = true;
    return lease;
  }

  accepted(lease: SyntheticLease, now: number) {
    if (!lease.pending) throw new Error("synthetic presence reply has no pending lease");
    lease.pending = false;
    lease.acknowledgedUntil = lease.retired ? 0 : now + TAB_LEASE_MS;
    lease.expiresAt = lease.acknowledgedUntil;
  }

  failed(lease: SyntheticLease) {
    lease.pending = false;
  }

  // the owner proved this exact run closed. an in-flight reply cannot revive it,
  // and next() waits for that request to join before reusing its tab.
  retired(runID: string) {
    for (const lease of this.leases.values()) {
      if (lease.host.runID !== runID) continue;
      lease.expiresAt = 0;
      lease.acknowledgedUntil = 0;
      lease.retired = true;
    }
  }

  snapshot(hosts: readonly Host[], now: number) {
    const current = new Set(hosts.map((host) => host.runID));
    const leases = [...this.leases.values()];
    return {
      target: this.target,
      records: this.leases.size,
      live: leases.filter(
        (lease) => !lease.retired && current.has(lease.host.runID) && lease.acknowledgedUntil > now,
      ).length,
      pending: leases.filter((lease) => lease.pending).length,
    };
  }
}
