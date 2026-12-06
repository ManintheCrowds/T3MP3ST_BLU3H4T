import { describe, expect, it } from 'vitest';
import { LeaseError, LeaseTable } from '../investigation/lease.js';

function table(ttlMs = 1000) {
  let now = 0;
  const leases = new LeaseTable({ ttlMs, clock: () => now });
  return { leases, advance: (ms: number) => { now += ms; } };
}

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (err) {
    return err instanceof LeaseError ? err.code : 'other';
  }
  return undefined;
}

describe('lease table', () => {
  it('grants a lease with an expiry one ttl out', () => {
    const { leases } = table();
    expect(leases.acquire('intent-1', 'worker-a')).toEqual({
      key: 'intent-1', holder: 'worker-a', acquiredAt: 0, lastHeartbeatAt: 0, expiresAt: 1000,
    });
  });

  it('refuses a second holder while the lease is live', () => {
    const { leases } = table();
    leases.acquire('intent-1', 'worker-a');
    expect(code(() => leases.acquire('intent-1', 'worker-b'))).toBe('held');
    expect(leases.get('intent-1')?.holder).toBe('worker-a');
  });

  it('re-acquiring by the same holder acts as a heartbeat', () => {
    const { leases, advance } = table();
    leases.acquire('intent-1', 'worker-a');
    advance(400);
    expect(leases.acquire('intent-1', 'worker-a')).toMatchObject({ acquiredAt: 0, lastHeartbeatAt: 400, expiresAt: 1400 });
  });

  it('extends the lease on heartbeat', () => {
    const { leases, advance } = table();
    leases.acquire('intent-1', 'worker-a');
    advance(900);
    leases.heartbeat('intent-1', 'worker-a');
    advance(900);
    expect(leases.get('intent-1')?.holder).toBe('worker-a');
  });

  it('loses a lease whose heartbeat went stale and lets another worker take it', () => {
    const { leases, advance } = table();
    leases.acquire('intent-1', 'worker-a');
    advance(1000);
    expect(leases.get('intent-1')).toBeUndefined();
    expect(leases.acquire('intent-1', 'worker-b').holder).toBe('worker-b');
    expect(code(() => leases.heartbeat('intent-1', 'worker-a'))).toBe('not_held');
  });

  it('refuses to revive a stale lease on heartbeat', () => {
    const { leases, advance } = table();
    leases.acquire('intent-1', 'worker-a');
    advance(1500);
    expect(code(() => leases.heartbeat('intent-1', 'worker-a'))).toBe('expired');
    expect(leases.list()).toHaveLength(0);
  });

  it('only lets the holder heartbeat or release', () => {
    const { leases } = table();
    leases.acquire('intent-1', 'worker-a');
    expect(code(() => leases.heartbeat('intent-1', 'worker-b'))).toBe('not_held');
    expect(code(() => leases.release('intent-1', 'worker-b'))).toBe('not_held');
    leases.release('intent-1', 'worker-a');
    expect(leases.get('intent-1')).toBeUndefined();
  });

  it('reaps only stale leases, oldest first', () => {
    const { leases, advance } = table();
    leases.acquire('intent-1', 'worker-a');
    advance(300);
    leases.acquire('intent-2', 'worker-b');
    advance(300);
    leases.acquire('intent-3', 'worker-c');
    advance(800);
    expect(leases.reap().map((lease) => lease.key)).toEqual(['intent-1', 'intent-2']);
    expect(leases.list().map((lease) => lease.key)).toEqual(['intent-3']);
    expect(leases.reap()).toEqual([]);
  });

  it('rejects a bad ttl and empty keys', () => {
    expect(() => new LeaseTable({ ttlMs: 0 })).toThrow(LeaseError);
    expect(() => new LeaseTable({ ttlMs: Number.NaN })).toThrow(LeaseError);
    const { leases } = table();
    expect(code(() => leases.acquire('', 'worker-a'))).toBe('bad_input');
    expect(code(() => leases.acquire('intent-1', ''))).toBe('bad_input');
  });

  it('returns copies so callers cannot extend a lease by mutation', () => {
    const { leases } = table();
    const lease = leases.acquire('intent-1', 'worker-a');
    lease.expiresAt = Number.MAX_SAFE_INTEGER;
    expect(leases.get('intent-1')?.expiresAt).toBe(1000);
  });
});
