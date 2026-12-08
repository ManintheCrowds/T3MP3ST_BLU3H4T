import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  ADJACENT_PATHS,
  EXEMPT_ROUTES,
  BOARD_COVERAGE,
  GATE_COVERAGE,
  HAND_CASE_COVERAGE,
  ROUTE_COVERAGE,
  SCRIPT_COVERAGE,
  type Coverage,
} from '../governance/board-coverage.js';
import { loadCases } from './board-gate-fixtures.js';

const here = dirname(fileURLToPath(import.meta.url));
const srcDir = join(here, '..');

/**
 * Extracts the public instance methods declared in a class source file:
 * declarations at the class-body indent (two spaces) whose modifier is not
 * private/protected/# and which are not the constructor. TS `private` is
 * not enforced at runtime, so the coverage check reads the declaration.
 */
function publicMethodsFromSource(relPath: string, className: string): string[] {
  const whole = readFileSync(join(srcDir, relPath), 'utf8');
  const start = whole.indexOf(`class ${className}`);
  const text = start >= 0 ? whole.slice(start) : whole;
  const names: string[] = [];
  for (const line of text.split('\n')) {
    const m = /^ {2}(?:public\s+)?(?:async\s+)?(?:static\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\(/.exec(line);
    if (!m) continue;
    if (/^ {2}(private|protected)\b/.test(line) || line.trimStart().startsWith('#')) continue;
    const name = m[1];
    if (['constructor', 'if', 'for', 'while', 'switch', 'catch', 'return'].includes(name)) continue;
    names.push(name);
  }
  return names;
}

function classify(registry: Record<string, Coverage>, methods: string[]): { missing: string[]; stale: string[] } {
  const set = new Set(methods);
  return {
    missing: methods.filter((m) => !(m in registry)),
    stale: Object.keys(registry).filter((m) => !set.has(m)),
  };
}

describe('board gate coverage registry', () => {
  it('CV01 classifies every public InvestigationBoard method', () => {
    expect(classify(BOARD_COVERAGE, publicMethodsFromSource('investigation/board.ts', 'InvestigationBoard'))).toEqual({ missing: [], stale: [] });
  });

  it('CV02 classifies every public ScpBoardGate method', () => {
    expect(classify(GATE_COVERAGE, publicMethodsFromSource('investigation/scp-gate.ts', 'ScpBoardGate'))).toEqual({ missing: [], stale: [] });
  });

  it('CV03 every write-shaped board method is GATED_WRITE and reads are GATED_READ', () => {
    for (const m of ['addGoal', 'proposeIntent', 'recordFact', 'linkFinding', 'addHint']) {
      expect(BOARD_COVERAGE[m].kind).toBe('GATED_WRITE');
    }
    for (const m of ['read', 'export']) expect(BOARD_COVERAGE[m].kind).toBe('GATED_READ');
    expect(GATE_COVERAGE.inspectWrite.kind).toBe('GATED_WRITE');
    expect(GATE_COVERAGE.inspectRead.kind).toBe('GATED_READ');
  });

  it('CV04 every EXEMPT entry carries a non-empty reason', () => {
    for (const reg of [BOARD_COVERAGE, GATE_COVERAGE]) {
      for (const cov of Object.values(reg)) {
        if (cov.kind === 'EXEMPT') expect(cov.reason.length).toBeGreaterThan(8);
      }
    }
  });

  it('CV05 every REST ledger write route is gated in source and registry', () => {
    const server = readFileSync(join(srcDir, 'server.ts'), 'utf8');
    expect(server).toContain('import { ledgerContentGate }');
    for (const route of ROUTE_COVERAGE) {
      expect(route.coverage.kind).toBe('GATED_WRITE');
      const re = new RegExp(`app\\.${route.method.toLowerCase()}\\('${route.path.replace(/[/:]/g, (c) => '\\' + c)}', ledgerContentGate`);
      expect(server, `${route.method} ${route.path} must use ledgerContentGate`).toMatch(re);
    }
    for (const s of SCRIPT_COVERAGE) expect(s.coverage.kind === 'GATED_WRITE' || s.coverage.kind === 'GATED_READ').toBe(true);
  });

  it('CV05b every server route is classified as gated or exempt (new routes fail closed)', () => {
    const server = readFileSync(join(srcDir, 'server.ts'), 'utf8');
    // Enumerate every write-ish Express route in source.
    const found = new Set<string>();
    for (const m of server.matchAll(/app\.(post|put|patch|delete)\('([^']+)'(,\s*ledgerContentGate)?/g)) {
      found.add(`${m[1].toUpperCase()} ${m[2]}`);
    }
    expect(found.size).toBeGreaterThan(0);
    const gated = new Set(ROUTE_COVERAGE.map((r) => `${r.method} ${r.path}`));
    const exempt = new Set(EXEMPT_ROUTES.map((r) => `${r.method} ${r.path}`));
    // No route is both gated and exempt.
    for (const g of gated) expect(exempt.has(g)).toBe(false);
    // Every route in source is classified exactly once.
    const unclassified = [...found].filter((r) => !gated.has(r) && !exempt.has(r));
    expect(unclassified, `unclassified routes (add to ROUTE_COVERAGE or EXEMPT_ROUTES): ${unclassified.join(', ')}`).toEqual([]);
    // Every classified route actually exists in source (no stale registry rows).
    for (const r of [...gated, ...exempt]) expect(found.has(r), `${r} is registered but not found in server.ts`).toBe(true);
    // Every exempt route carries a reason.
    for (const r of EXEMPT_ROUTES) expect(r.reason.length).toBeGreaterThan(12);
  });

  it('CV05c a newly added ungated route would be caught', () => {
    // Simulate server source with a new ungated content route not in either registry.
    const fakeSource = "app.post('/api/brand-new/thing', (req, res) => {});";
    const found = new Set<string>();
    for (const m of fakeSource.matchAll(/app\.(post|put|patch|delete)\('([^']+)'(,\s*ledgerContentGate)?/g)) {
      found.add(`${m[1].toUpperCase()} ${m[2]}`);
    }
    const gated = new Set(ROUTE_COVERAGE.map((r) => `${r.method} ${r.path}`));
    const exempt = new Set(EXEMPT_ROUTES.map((r) => `${r.method} ${r.path}`));
    const unclassified = [...found].filter((r) => !gated.has(r) && !exempt.has(r));
    expect(unclassified).toEqual(['POST /api/brand-new/thing']);
  });

  it('CV06 the registry check fails for a deliberately ungated public method', () => {
    const withUngated = [...publicMethodsFromSource('investigation/board.ts', 'InvestigationBoard'), 'recordSecretFact'];
    expect(classify(BOARD_COVERAGE, withUngated).missing).toContain('recordSecretFact');
  });

  it('CV07 names an owner and a date for every uncovered adjacent path', () => {
    expect(ADJACENT_PATHS.length).toBeGreaterThan(0);
    for (const p of ADJACENT_PATHS) {
      expect(p.owner.length).toBeGreaterThan(0);
      expect(p.recorded).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(p.where.length).toBeGreaterThan(0);
    }
  });

  it('CV08 maps every hand case id to a test or an owned exception', () => {
    const hand = loadCases('board_gate_cases.json').hand_cases;
    const testFiles = readdirSync(here).filter((f) => f.endsWith('.ts'));
    const sources = testFiles.map((f) => readFileSync(join(here, f), 'utf8')).join('\n');

    // Each category maps to the test(s) that exercise it. Verify those files exist and reference the fixtures.
    for (const [cat, entry] of Object.entries(HAND_CASE_COVERAGE)) {
      for (const file of entry.tests) {
        expect(testFiles, `missing test file for ${cat}: ${file}`).toContain(file);
      }
      expect(entry.tests, `${cat} must be asserted by the per-id hand-case test`).toContain('board-gate-hand-cases.test.ts');
    }

    // Owned exceptions: individual ids not asserted by a dedicated test (none currently).
    const owned = new Set<string>(Object.values(HAND_CASE_COVERAGE).flatMap((e) => e.ownedExceptions ?? []));
    const categories = new Set(Object.keys(HAND_CASE_COVERAGE));
    const unmapped = hand.filter((c) => !categories.has(c.cat) && !owned.has(c.id)).map((c) => c.id);
    expect(unmapped, `hand cases with no category coverage: ${unmapped.join(', ')}`).toEqual([]);

    // Backstop: the per-id test registers one `it` for every hand case in the fixture.
    const perId = readFileSync(join(here, 'board-gate-hand-cases.test.ts'), 'utf8');
    expect(perId).toContain('for (const c of HAND)');
    expect(perId).toContain('it(`${c.id}: ${c.name}`');
    expect(sources).toContain('...file.hand_cases');
  });
});
