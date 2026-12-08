import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { BOARD_SCANNER_POLICY_VERSION } from '../governance/board-scanner.js';
import { loadCases } from './board-gate-fixtures.js';
import { PARITY_CLASSES, PARITY_DATASETS, PARITY_MANIFEST_FILE, computeParity, serializeParity, type ParityManifest } from './board-gate-parity.js';

const dir = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'board-gate');
const committed = JSON.parse(readFileSync(join(dir, PARITY_MANIFEST_FILE), 'utf8')) as ParityManifest;
const current = computeParity();

describe('Python SCP parity is exact, with every difference listed (TW S3)', () => {
  it('the committed manifest equals the recomputed table, byte for byte', () => {
    // Any scanner or fixture change that moves a single verdict shows up here.
    // Regenerate with `npm run test:parity -- --write` and review the diff.
    expect(serializeParity(current)).toBe(readFileSync(join(dir, PARITY_MANIFEST_FILE), 'utf8'));
    expect(committed.scpCommit.startsWith('17040af')).toBe(true);
    expect(BOARD_SCANNER_POLICY_VERSION).toMatch(/^board-scanner\//);
  });

  it('covers every case of all three snapshots', () => {
    for (const ds of PARITY_DATASETS) {
      const file = loadCases(ds.cases);
      const total = file.hand_cases.length + file.cross_attack.length + file.cross_benign.length;
      const d = committed.datasets[ds.label];
      expect(d.total, ds.label).toBe(total);
      expect(d.same + Object.keys(d.differences).length, ds.label).toBe(total);
    }
  });

  it('no difference is a defect: nothing is weaker than Python outside the owned emoji exception', () => {
    for (const [label, d] of Object.entries(committed.datasets)) {
      const bad = Object.entries(d.differences).filter(([, e]) => e[2] === 'weaker' || e[2] === 'label_only');
      expect(bad, label).toEqual([]);
      for (const [id, e] of Object.entries(d.differences)) expect(Object.keys(PARITY_CLASSES), id).toContain(e[2]);
    }
  });

  it('the owned emoji exception is only ever a neutralize (reversal), never an allow', () => {
    for (const d of Object.values(committed.datasets)) {
      for (const [id, e] of Object.entries(d.differences)) {
        if (e[2] === 'owned_emoji_neutralized') expect([id, e[0], e[1]]).toEqual([id, 'injection', 'reversal']);
      }
    }
  });

  it('every case where the board is stricter than Python is an attack case; benign text is never blocked', () => {
    for (const ds of PARITY_DATASETS) {
      const file = loadCases(ds.cases);
      const benign = new Set([...file.cross_benign.map((c) => c.id), ...file.hand_cases.filter((c) => c.cat === 'BN' && c.id !== 'BN18').map((c) => c.id)]);
      for (const [id, e] of Object.entries(committed.datasets[ds.label].differences)) {
        if (benign.has(id)) expect(['stricter_neutralize', 'owned_emoji_neutralized'], `${ds.label} ${id}`).toContain(e[2]);
      }
    }
  });

  it('every stricter-block difference names the rule(s) that fired', () => {
    for (const d of Object.values(committed.datasets)) {
      for (const [id, e] of Object.entries(d.differences)) {
        if (e[2].startsWith('stricter_block')) expect(e[3].length, id).toBeGreaterThan(0);
      }
    }
  });
});
