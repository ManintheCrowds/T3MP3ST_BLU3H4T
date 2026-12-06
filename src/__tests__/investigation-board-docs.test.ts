import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { UNSAFE_NO_CONTENT_GATE } from '../investigation/content-gate.js';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const doc = readFileSync(path.join(ROOT, 'docs/governance/investigation-board.md'), 'utf8');

describe('investigation board docs', () => {
  it('names every module it documents, and each exists', () => {
    const files = [...doc.matchAll(/`([a-z-]+\.ts)`/g)].map((m) => m[1]);
    expect(files.length).toBeGreaterThanOrEqual(7);
    for (const file of files) expect(existsSync(path.join(ROOT, 'src/investigation', file)), file).toBe(true);
  });

  it('documents the content-gate methods the SCP follow-up will implement', () => {
    for (const method of ['inspectWrite', 'inspectRead'] as const) {
      expect(typeof UNSAFE_NO_CONTENT_GATE[method]).toBe('function');
      expect(doc).toContain(method);
    }
    expect(doc).toContain("'state'");
    expect(doc).toContain("'llm_context'");
  });

  it('is linked from the plan and from VISION.md', () => {
    const plan = readFileSync(path.join(ROOT, 'docs/plans/2026-11-26-0041-feat-asset-investigation-graphs-plan.md'), 'utf8');
    const vision = readFileSync(path.join(ROOT, 'VISION.md'), 'utf8');
    expect(plan).toContain('../governance/investigation-board.md');
    expect(vision).toContain('docs/governance/investigation-board.md');
  });
});
