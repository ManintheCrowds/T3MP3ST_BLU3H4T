/**
 * Every place the server starts a child process or an agent CLI, with how it is governed
 * (Threat_Watch #10 r1 S8). A new or removed call site fails this test until it is listed here with a
 * reason, so an ungoverned agent spawn cannot slip in unnoticed. Scans src/ (not tests, not
 * src/investigation, which #9 owns).
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'fs';
import { join, relative, resolve } from 'path';
import { WorkerPool } from '../agent/local-agents.js';
import type { AgentDetection, LocalAgentId, WorkerPoolDeps } from '../agent/local-agents.js';

const SRC = resolve(__dirname, '..');
const CALL = /(?<![.\w])(spawn|spawnSync|execFile|execFileSync|execSync|fork|runLocalAgent|localAgentChat|pingLocalAgent)\(/g;

/** file -> call -> [count, how it is governed] */
const SITES: Record<string, Record<string, [number, string]>> = {
  'agent/local-agents.ts': {
    spawn: [2, 'runLocalAgent and localAgentChat: allow-listed env, scratch cwd, least-privilege flags, absolute binary, prompt on stdin'],
    execFile: [1, 'detection runs `<agent> --version` by absolute path with the allow-listed env; no prompt, no quota'],
    execFileSync: [1, 'macOS keychain presence check (`security find-generic-password`); reads no secret'],
    runLocalAgent: [2, 'pingLocalAgent and the WorkerPool default runner; every pool spawn goes through admit (default-deny)'],
  },
  'server.ts': {
    spawn: [1, 'OWNED EXCEPTION (pre-existing, not changed here): codex backbone call, read-only sandbox, approval never'],
    pingLocalAgent: [2, 'OWNED EXCEPTION: operator-initiated liveness ping from the local-agents API, fixed tiny prompt'],
    runLocalAgent: [1, 'OWNED EXCEPTION: operator /dispatch from the local-agents API; same least-privilege spawn, no pool admit'],
  },
  'llm/index.ts': {
    spawn: [1, 'OWNED EXCEPTION (pre-existing, not changed here): codex LLM backend, read-only sandbox, approval never'],
    localAgentChat: [1, 'OWNED EXCEPTION: LLM backbone text completion; least-privilege spawn, no tools for the work it asks'],
  },
  'cli.ts': {
    execSync: [2, 'OWNED EXCEPTION: interactive `setup` command run by the operator at the terminal'],
  },
};

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const rel = relative(SRC, p).split('\\').join('/');
    if (rel === '__tests__' || rel === 'investigation' || rel.startsWith('investigation/')) continue;
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.ts$/.test(name) && !/\.d\.ts$/.test(name)) out.push(p);
  }
  return out;
}

describe('spawn-site coverage (TW #10 S8)', () => {
  it('every child-process and agent-CLI call site in src/ is listed with how it is governed', () => {
    const found: Record<string, Record<string, number>> = {};
    for (const file of walk(SRC)) {
      const rel = relative(SRC, file).split('\\').join('/');
      for (const line of readFileSync(file, 'utf8').split('\n')) {
        if (/^\s*(\/\/|\*)/.test(line) || /\bfunction\s+\w+\(/.test(line) || /re:\s*\//.test(line)) continue;
        for (const m of line.matchAll(CALL)) {
          found[rel] ??= {};
          found[rel][m[1]] = (found[rel][m[1]] ?? 0) + 1;
        }
      }
    }
    const expected = Object.fromEntries(Object.entries(SITES).map(([f, calls]) => [f, Object.fromEntries(Object.entries(calls).map(([c, [n]]) => [c, n]))]));
    expect(found).toEqual(expected);
  });
});

describe('a WorkerPool with no admit denies by default (TW #10 S8)', () => {
  const detect = async (): Promise<AgentDetection[]> => (['claude', 'codex', 'hermes'] as LocalAgentId[]).map((id) => ({ id, label: id, vendor: 'x', bin: id, blurb: '', invokeHint: '', installed: true, authed: true, ready: true }));

  it('no admit: rejected with NO_ADMIT and nothing spawns', async () => {
    const calls: string[] = [];
    const run: WorkerPoolDeps['run'] = async (_a, p) => { calls.push(p); return { ok: true, latencyMs: 1, output: 'x' }; };
    const r = await new WorkerPool({ deps: { run, detect } }).submit({ id: 'a', prompt: 'p' });
    expect(r.outcome).toBe('rejected');
    expect(r.reason).toMatch(/^NO_ADMIT/);
    expect(calls).toHaveLength(0);
  });

  it('only the explicit unsafeNoAdmit opt-out runs ungoverned first attempts; truthy look-alikes do not', async () => {
    const calls: string[] = [];
    const run: WorkerPoolDeps['run'] = async (_a, p) => { calls.push(p); return { ok: true, latencyMs: 1, output: 'x' }; };
    const loose = new WorkerPool({ unsafeNoAdmit: 1 as unknown as boolean, deps: { run, detect } });
    expect((await loose.submit({ id: 'b', prompt: 'p' })).outcome).toBe('rejected');
    const optOut = new WorkerPool({ unsafeNoAdmit: true, deps: { run, detect } });
    expect((await optOut.submit({ id: 'c', prompt: 'p' })).outcome).toBe('ok');
    expect(calls).toEqual(['p']);
  });
});
