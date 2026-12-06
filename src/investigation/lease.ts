/**
 * Time-bounded leases for the investigation board.
 *
 * A lease gives one holder exclusive use of a key (an intent id, or a
 * mission's reason slot) until it is released or its heartbeat goes stale.
 * Time comes from an injected clock so tests never sleep.
 */

export type Clock = () => number;

/** Default clock: wall-clock origin plus a monotonic offset, so it never steps backwards. */
export const monotonicNow: Clock = () => performance.timeOrigin + performance.now();

/** Largest time a Date can hold; beyond it toISOString throws. */
export const MAX_CLOCK_MS = 8.64e15;
/** A reading this far ahead of the last one is a spike, not time passing (one year). */
export const MAX_CLOCK_JUMP_MS = 366 * 24 * 60 * 60 * 1000;

/**
 * Wraps `clock` so it never goes backwards (a backward step reads as the
 * last value). A reading that is not a finite number inside the Date range,
 * or that jumps more than a year past the last reading, throws
 * LeaseError('bad_input') before the caller changes anything, and is not
 * remembered: one wild reading from an injected clock neither breaks the
 * board with a RangeError nor ratchets time forward for good.
 */
export function monotonicClock(clock: Clock = monotonicNow): Clock {
  let last = Number.NEGATIVE_INFINITY;
  return () => {
    const now = clock();
    if (typeof now !== 'number' || !Number.isFinite(now) || Math.abs(now) > MAX_CLOCK_MS) {
      throw new LeaseError('bad_input', 'clock returned an invalid time');
    }
    if (Number.isFinite(last) && now - last > MAX_CLOCK_JUMP_MS) throw new LeaseError('bad_input', 'clock jumped implausibly far ahead');
    last = Math.max(last, now);
    return last;
  };
}

export interface Lease {
  key: string;
  holder: string;
  acquiredAt: number;
  lastHeartbeatAt: number;
  expiresAt: number;
}

export interface LeaseTableOptions {
  /** How long a lease lives after its last heartbeat, in ms. */
  ttlMs: number;
  clock?: Clock;
}

export class LeaseError extends Error {
  constructor(
    readonly code: 'held' | 'not_held' | 'expired' | 'bad_input',
    message: string,
  ) {
    super(message);
    this.name = 'LeaseError';
  }
}

export class LeaseTable {
  private readonly leases = new Map<string, Lease>();
  private readonly ttlMs: number;
  private readonly clock: Clock;

  constructor(options: LeaseTableOptions) {
    if (!Number.isFinite(options.ttlMs) || options.ttlMs <= 0) {
      throw new LeaseError('bad_input', 'lease ttl must be a positive number of ms');
    }
    this.ttlMs = options.ttlMs;
    this.clock = monotonicClock(options.clock ?? monotonicNow);
  }

  get ttl(): number {
    return this.ttlMs;
  }

  now(): number {
    return this.clock();
  }

  /** Takes the key for `holder`. An expired lease held by someone else is taken over. */
  acquire(key: string, holder: string): Lease {
    if (!key || !holder) throw new LeaseError('bad_input', 'lease needs a key and a holder');
    const current = this.active(key);
    if (current && current.holder !== holder) {
      throw new LeaseError('held', `${key} is held by another worker`);
    }
    if (current) {
      return this.heartbeat(key, holder);
    }
    const now = this.clock();
    const lease: Lease = { key, holder, acquiredAt: now, lastHeartbeatAt: now, expiresAt: now + this.ttlMs };
    this.leases.set(key, lease);
    return { ...lease };
  }

  /** Extends the holder's lease. A stale lease is lost and cannot be revived. */
  heartbeat(key: string, holder: string): Lease {
    const lease = this.leases.get(key);
    if (!lease || lease.holder !== holder) {
      throw new LeaseError('not_held', `${key} is not held by this worker`);
    }
    const now = this.clock();
    if (now >= lease.expiresAt) {
      this.leases.delete(key);
      throw new LeaseError('expired', `lease on ${key} expired`);
    }
    lease.lastHeartbeatAt = now;
    lease.expiresAt = now + this.ttlMs;
    return { ...lease };
  }

  /** Gives the key back. Only the current holder can release it. */
  release(key: string, holder: string): Lease {
    const lease = this.leases.get(key);
    if (!lease || lease.holder !== holder) {
      throw new LeaseError('not_held', `${key} is not held by this worker`);
    }
    this.leases.delete(key);
    return { ...lease };
  }

  /** Removes every stale lease and returns them, oldest expiry first. */
  reap(): Lease[] {
    const now = this.clock();
    const expired: Lease[] = [];
    for (const lease of this.leases.values()) {
      if (now >= lease.expiresAt) expired.push({ ...lease });
    }
    for (const lease of expired) this.leases.delete(lease.key);
    return expired.sort((a, b) => a.expiresAt - b.expiresAt);
  }

  /** The live lease on `key`, or undefined. Does not reap. */
  get(key: string): Lease | undefined {
    const lease = this.active(key);
    return lease ? { ...lease } : undefined;
  }

  list(): Lease[] {
    const now = this.clock();
    return [...this.leases.values()].filter((lease) => now < lease.expiresAt).map((lease) => ({ ...lease }));
  }

  /** Drops a lease without a holder check. For board-level cleanup only. */
  drop(key: string): void {
    this.leases.delete(key);
  }

  private active(key: string): Lease | undefined {
    const lease = this.leases.get(key);
    if (!lease) return undefined;
    return this.clock() < lease.expiresAt ? lease : undefined;
  }
}
