import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { UNSAFE_NO_CONTENT_GATE, isUnsafeNoContentGate } from '../investigation/content-gate.js';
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

  // Static reachability guard (Auditor r4-M3): the opt-out must be unreachable from ANY shipped or
  // operational code path, not just src/. That means the production source tree AND the scripts/
  // tree (the CLI and swarm entry points live in scripts/, e.g. scripts/cli-swarm.mjs). The only
  // files that may name it are its definition (content-gate.ts) and the board guard that warns on it.
  const ROOT = join(__dirname, '..', '..');
  const SRC = join(ROOT, 'src');
  const SCRIPTS = join(ROOT, 'scripts');
  const ALLOWED = new Set(['src/investigation/content-gate.ts', 'src/investigation/board.ts']);
  // Harden against the evasions NIT 1 named: a split-string key ('UNSAFE_NO_'+'CONTENT_GATE') and a
  // namespace import of content-gate (import * as cg from './content-gate.js'; cg[...]).
  const OPT_OUT_RE = /UNSAFE_NO_CONTENT_GATE|isUnsafeNoContentGate|['"]UNSAFE_NO_['"]|['"]CONTENT_GATE['"]|import\s*\*\s*as\s+\w+\s+from\s+['"][^'"]*content-gate/;
  const CODE_EXT = ['.ts', '.mjs', '.cjs', '.js'];

  function walkCode(dir: string, rel: string): string[] {
    const out: string[] = [];
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return out;
    }
    for (const name of entries) {
      const full = join(dir, name);
      const r = rel ? `${rel}/${name}` : name;
      if (statSync(full).isDirectory()) {
        if (name === '__tests__' || name === 'node_modules') continue;
        out.push(...walkCode(full, r));
      } else if (CODE_EXT.some((e) => name.endsWith(e))) {
        out.push(r);
      }
    }
    return out;
  }

  // Scan a root for files that name the opt-out, excluding an allow-list (relative-to-ROOT keys).
  function offendersIn(root: string, relBase: string, allowed: Set<string>): string[] {
    return walkCode(root, relBase).filter(
      (f) => !allowed.has(f) && OPT_OUT_RE.test(readFileSync(join(ROOT, f), 'utf8')),
    );
  }

  it('no production source outside its definition and the board guard references the opt-out', () => {
    expect(offendersIn(SRC, 'src', ALLOWED)).toEqual([]);
  });

  it('no script, CLI or swarm entry point references the opt-out (Auditor r4-M3)', () => {
    // scripts/ holds cli-swarm.mjs, cli-hunt.mjs and the other operational entry points.
    expect(offendersIn(SCRIPTS, 'scripts', ALLOWED)).toEqual([]);
  });

  it('the reachability scan catches the opt-out planted in a scripts-style entry point', () => {
    // Prove the scan would fail if a swarm/CLI entry point selected the opt-out. Done in a temp dir
    // so nothing is written into the repo tree.
    const tmp = mkdtempSync(join(tmpdir(), 'reach-'));
    try {
      const scriptsDir = join(tmp, 'scripts');
      mkdirSync(scriptsDir, { recursive: true });
      writeFileSync(join(scriptsDir, 'cli-swarm.mjs'), 'import { UNSAFE_NO_CONTENT_GATE } from "../src/investigation/content-gate.js";\n');
      writeFileSync(join(scriptsDir, 'benign.mjs'), 'export const ok = 1;\n');
      const offenders = walkCode(scriptsDir, 'scripts').filter((f) =>
        OPT_OUT_RE.test(readFileSync(join(scriptsDir, f.replace(/^scripts\//, '')), 'utf8')),
      );
      expect(offenders).toContain('scripts/cli-swarm.mjs');
      expect(offenders).not.toContain('scripts/benign.mjs');
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  // Behaviour-based guard (NIT 1): rather than only grepping, prove the gate is actually ACTIVE when a
  // board is built the production way - its view is stamped `configured`, not `none` - and that the
  // opt-out predicate reflects the real gate identity. This holds regardless of how a caller imports.
  it('a production-configured board gates content (view stamped configured, not none)', async () => {
    const human = auth.human('operator-a');
    const real = new InvestigationBoard({ ...baseOptions, contentGate: allowAllGate() });
    expect(isUnsafeNoContentGate(allowAllGate())).toBe(false);
    expect((await real.read(human)).contentGate).toBe('configured');

    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    let unsafe: InvestigationBoard;
    try { unsafe = new InvestigationBoard({ ...baseOptions, contentGate: UNSAFE_NO_CONTENT_GATE }); } finally { warn.mockRestore(); }
    expect(isUnsafeNoContentGate(UNSAFE_NO_CONTENT_GATE)).toBe(true);
    expect((await unsafe.read(human)).contentGate).toBe('none');
  });

  it('no source selects the opt-out from env or config', () => {
    const offenders = walkCode(SRC, 'src').filter((f) => {
      const src = readFileSync(join(ROOT, f), 'utf8');
      return OPT_OUT_RE.test(src) && /process\.env/.test(src);
    });
    expect(offenders).toEqual([]);
  });
});
