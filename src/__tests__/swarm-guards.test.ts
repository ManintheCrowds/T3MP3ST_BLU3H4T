/**
 * Guard tests for cli-swarm that mutation testing showed were unpinned (Auditor #10 r2 L5):
 * S20 salvage with nothing to salvage, N53 continuation data cap, W18 rate-limit stderr window,
 * W28 the quote gate's dev/ino re-check. Imports the real functions; no agent is spawned.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import fs from 'fs';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

type Run = (p: string, o: { label: string; timeoutMs: number }) => Promise<Record<string, unknown>>;
interface M {
  runWithSalvage: (o: { run: Run; parse: (t: string) => unknown[] | null; prompt: string; label: string; timeoutMs: number; salvageTimeoutMs: number; maxAttempts?: number }) => Promise<Record<string, unknown>>;
  isRateLimited: (o: { code: number; stderr?: string; reply?: string }) => boolean;
  quoteInRepo: (repo: string, f: Record<string, unknown>) => boolean;
}
const load = async (): Promise<M> => (await import('../../scripts/cli-swarm.mjs' as string)) as M;
const parse = (t: string): unknown[] | null => { try { const v = JSON.parse(t); return Array.isArray(v) ? v : null; } catch { return null; } };

describe('salvage with nothing to salvage (S20)', () => {
  it('a timeout with no output and no stderr runs no conclude pass and is lost', async () => {
    const m = await load();
    const prompts: string[] = [];
    const r = await m.runWithSalvage({ run: async (p) => { prompts.push(p); return { ok: false, text: '', error: 'timeout' }; }, parse, prompt: 'TASK', label: 'x', timeoutMs: 1, salvageTimeoutMs: 1 });
    expect(prompts).toEqual(['TASK']); // one call: no conclude prompt was built from nothing
    expect(r.ok).toBe(false);
    expect(r.error).toBe('timeout');
    expect(r.salvaged).toBe(false);
  });

  it('a requeue after an attempt that left nothing re-sends the original prompt and is not flagged carried', async () => {
    const m = await load();
    const prompts: string[] = [];
    let n = 0;
    const r = await m.runWithSalvage({ run: async (p) => { prompts.push(p); return ++n === 1 ? { ok: false, text: '', error: 'timeout' } : { ok: true, text: '[]' }; }, parse, prompt: 'TASK', label: 'x', timeoutMs: 1, salvageTimeoutMs: 1, maxAttempts: 2 });
    expect(prompts).toEqual(['TASK', 'TASK']);
    expect(r.ok).toBe(true);
    expect(r.carriedUntrusted).toBe(false);
  });

  it('control: output left behind does trigger exactly one conclude pass', async () => {
    const m = await load();
    const prompts: string[] = [];
    const r = await m.runWithSalvage({ run: async (p) => { prompts.push(p); return prompts.length === 1 ? { ok: false, text: 'partial lead in lib/a.js', error: 'timeout' } : { ok: true, text: '[]' }; }, parse, prompt: 'TASK', label: 'x', timeoutMs: 1, salvageTimeoutMs: 1 });
    expect(prompts).toHaveLength(2);
    expect(r.salvaged).toBe(true);
  });
});

describe('what a requeue or salvage carries is capped (N53)', () => {
  it('a 5 MB partial answer and 5 MB of stderr reach the next prompt as at most about 7 KB of data', async () => {
    const m = await load();
    const prompts: string[] = [];
    let n = 0;
    await m.runWithSalvage({
      run: async (p) => { prompts.push(p); ++n; return n === 1 ? { ok: false, text: 'A'.repeat(5_000_000), stderr: 'B'.repeat(5_000_000), error: 'timeout' } : n === 2 ? { ok: false, text: '', error: 'conclude failed' } : { ok: true, text: '[]' }; },
      parse, prompt: 'TASK', label: 'x', timeoutMs: 1, salvageTimeoutMs: 1, maxAttempts: 2,
    });
    expect(prompts).toHaveLength(3); // run, conclude pass (fails), requeue
    for (const p of prompts.slice(1)) expect(p.length, 'carried prompt length').toBeLessThan(12_000);
    expect(prompts[1]).toMatch(/stopped/); // the conclude prompt
    expect(prompts[2]).toMatch(/previous attempt/); // the requeue prompt carries the capped data
  });
});

describe('the rate-limit window is bounded (W18)', () => {
  it('a rate-limit line in the last 8000 characters of stderr counts; one pushed out of the window does not', async () => {
    const m = await load();
    const line = 'error: 429 Too Many Requests\n';
    expect(m.isRateLimited({ code: 1, stderr: 'x'.repeat(1000) + line, reply: '' })).toBe(true);
    expect(m.isRateLimited({ code: 1, stderr: line + 'x'.repeat(20_000), reply: '' })).toBe(false);
    expect(m.isRateLimited({ code: 0, stderr: 'noise\n'.repeat(500) + line, reply: '' })).toBe(true);
    expect(m.isRateLimited({ code: 0, stderr: line + 'noise\n'.repeat(5000), reply: '' })).toBe(false);
  });
});

describe('the quote gate re-checks that the file it read is the file it checked (W28)', () => {
  const dirs: string[] = [];
  afterEach(() => { vi.restoreAllMocks(); for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
  const target = (): string => {
    const d = mkdtempSync(join(tmpdir(), 't3mp3st-quote-')); dirs.push(d);
    mkdirSync(join(d, 'lib')); writeFileSync(join(d, 'lib', 'a.js'), 'function run(userInput) {\n  return eval(userInput);\n}\n');
    return d;
  };
  const claim = { file: 'lib/a.js', line: 2, exact_code: 'return eval(userInput);' };

  it('control: a real quote in a regular file passes', async () => {
    const m = await load();
    expect(m.quoteInRepo(target(), claim)).toBe(true);
  });

  it('a file swapped between the check and the open (different inode) is refused, even though its content matches', async () => {
    const m = await load();
    const repo = target();
    const real = fs.lstatSync.bind(fs);
    vi.spyOn(fs, 'lstatSync').mockImplementation(((p: fs.PathLike, o?: unknown) => {
      const st = real(p, o as never) as fs.Stats;
      return String(p).endsWith('a.js') ? Object.assign(Object.create(Object.getPrototypeOf(st)), st, { ino: st.ino + 1 }) : st;
    }) as typeof fs.lstatSync);
    expect(m.quoteInRepo(repo, claim)).toBe(false);
  });

  it('a different device is refused too', async () => {
    const m = await load();
    const repo = target();
    const real = fs.lstatSync.bind(fs);
    vi.spyOn(fs, 'lstatSync').mockImplementation(((p: fs.PathLike, o?: unknown) => {
      const st = real(p, o as never) as fs.Stats;
      return String(p).endsWith('a.js') ? Object.assign(Object.create(Object.getPrototypeOf(st)), st, { dev: st.dev + 1 }) : st;
    }) as typeof fs.lstatSync);
    expect(m.quoteInRepo(repo, claim)).toBe(false);
  });
});
