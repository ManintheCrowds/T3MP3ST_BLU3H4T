import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { UNSAFE_NO_CONTENT_GATE } from '../investigation/content-gate.js';
import { allowAllGate } from './helpers/board-gates.js';
import { BoardAuthority } from '../investigation/principals.js';

const auth = new BoardAuthority();
const baseOptions = {
  missionId: 'mission-1',
  scope: ['app.example.invalid', '192.0.2.10'],
  authority: auth,
  assetIds: ['asset-1'],
  claimTtlMs: 1000,
  reasonTtlMs: 1000,
  clock: () => Date.parse('2026-12-06T12:00:00.000Z'),
};

// Auditor r3-L5: a board built without a content gate must shout at construction, and that opt-out
// must be unreachable from the server, the CLI or the swarm, or from any env/config value.
describe('Auditor r3-L5: UNSAFE_NO_CONTENT_GATE warns loudly and is unreachable in production', () => {
  it('warns at construction when built with UNSAFE_NO_CONTENT_GATE', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    let calls: unknown[][];
    try {
      new InvestigationBoard({ ...baseOptions, contentGate: UNSAFE_NO_CONTENT_GATE });
      calls = warn.mock.calls.slice();
    } finally {
      warn.mockRestore();
    }
    expect(calls).toHaveLength(1);
    const msg = String(calls[0]?.[0] ?? '');
    expect(msg).toMatch(/UNSAFE_NO_CONTENT_GATE/);
    expect(msg).toMatch(/SECURITY/);
  });

  it('does NOT warn when built with a real content gate', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    let calls: unknown[][];
    try {
      new InvestigationBoard({ ...baseOptions, contentGate: allowAllGate() });
      calls = warn.mock.calls.slice();
    } finally {
      warn.mockRestore();
    }
    expect(calls).toHaveLength(0);
  });

  // Static guard: the only non-test source files that may name the opt-out are its definition
  // (content-gate.ts) and the board guard that detects/warns on it (board.ts). No entrypoint may
  // reference it, and nothing may select it from process.env.
  const SRC = join(__dirname, '..');
  const ALLOWED = new Set(['investigation/content-gate.ts', 'investigation/board.ts']);
  function walk(dir: string, rel = ''): string[] {
    const out: string[] = [];
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const r = rel ? `${rel}/${name}` : name;
      if (statSync(full).isDirectory()) {
        if (name === '__tests__' || name === 'node_modules') continue;
        out.push(...walk(full, r));
      } else if (name.endsWith('.ts')) {
        out.push(r);
      }
    }
    return out;
  }
  const files = walk(SRC);

  it('no production source outside its definition and the board guard references the opt-out', () => {
    const offenders = files.filter((f) => !ALLOWED.has(f) && /UNSAFE_NO_CONTENT_GATE|isUnsafeNoContentGate/.test(readFileSync(join(SRC, f), 'utf8')));
    expect(offenders).toEqual([]);
  });

  it('no source selects the opt-out from env or config', () => {
    // No file reads process.env near the opt-out, nor assigns UNSAFE_NO_CONTENT_GATE conditionally.
    const offenders = files.filter((f) => {
      const src = readFileSync(join(SRC, f), 'utf8');
      return /UNSAFE_NO_CONTENT_GATE/.test(src) && /process\.env/.test(src);
    });
    expect(offenders).toEqual([]);
  });
});
