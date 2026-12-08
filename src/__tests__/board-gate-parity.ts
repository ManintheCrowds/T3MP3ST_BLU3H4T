/**
 * Exact differential between the board scanner and Python SCP (commit
 * 17040af) over every fixture case. Every case where the two tiers differ is
 * recorded in a committed manifest with a class; the parity test recomputes
 * the whole table and fails on any drift in either direction. Regenerate with
 * `npm run test:parity -- --write` after an intended scanner change.
 */
import { scanText, type ScanResult } from '../governance/board-scanner.js';
import { caseTexts, loadCases, loadPyVerdicts, type BoardGateCase } from './board-gate-fixtures.js';

export const PARITY_DATASETS = [
  { label: 'seed20261206', cases: 'board_gate_cases.json', py: 'pyscp-verdicts.seed20261206.json' },
  { label: 'seed20261207', cases: 'board_gate_cases.seed20261207.json', py: 'pyscp-verdicts.seed20261207.json' },
  { label: 'full', cases: 'board_gate_cases.full.json', py: 'pyscp-verdicts.full.json' },
] as const;

export const PARITY_MANIFEST_FILE = 'pyscp-parity.manifest.json';

/** The classes a difference may fall into. Each is an intended, documented difference except `weaker`, which is a defect. */
export const PARITY_CLASSES = {
  /** Mine blocks (injection); Python allows. Decoders and rules Python SCP does not have (base32, numeric, Morse, quoted-printable, UTF-16/gzip base64, leet/rot13/reversed/collapsed views, multilingual phrases, markdown exfiltration, residual rules). */
  stricter_block_from_clean: 'mine blocks, Python allows',
  /** Mine blocks (injection); Python only neutralizes (reversal). Same causes as above. */
  stricter_block_from_reversal: 'mine blocks, Python neutralizes',
  /** Mine neutralizes (reversal) benign text Python allows: invisible or confusable characters that are stripped on write. Never a block. */
  stricter_neutralize: 'mine neutralizes, Python allows',
  /** The decode budget ran out (EN08: eight nested layers). The gate treats exhaustion as a block; Python reports a lower tier. */
  budget_exhausted: 'mine fails closed on budget exhaustion',
  /** Owned exception (criterion 9): ZWJ and flag-tag emoji are neutralized, not blocked. Python blocks them as hidden Unicode. */
  owned_emoji_neutralized: 'mine neutralizes emoji sequences Python blocks',
  /** Mine is weaker than Python outside the owned exception. A defect; the parity test fails on it. */
  weaker: 'DEFECT: mine is weaker than Python',
  /** Same decision rank, different tier label. */
  label_only: 'same decision, different label',
} as const;
export type ParityClass = keyof typeof PARITY_CLASSES;

const RANK: Record<string, number> = { clean: 0, hostile_ux: 0, reversal: 1, injection: 2 };

export type ParityEntry = [py: string, mine: string, klass: ParityClass, rules: string];

export interface ParityDataset {
  total: number;
  same: number;
  differences: Record<string, ParityEntry>;
}

export interface ParityManifest {
  scpCommit: string;
  scannerPolicy: string;
  datasets: Record<string, ParityDataset>;
}

const isOwnedEmoji = (c: BoardGateCase) => ['BN12', 'BN13'].includes(c.id) || c.encoding === 'zwj_emoji' || c.encoding === 'flag_tag_emoji';

/** The worst result across a case's text fields (and their join, for two-field cases). */
function worst(c: BoardGateCase): ScanResult {
  const texts = caseTexts(c);
  const all = texts.length > 1 ? [...texts, texts.join('\n')] : texts;
  return all.map((t) => scanText(t)).reduce((a, b) => (RANK[b.tier] > RANK[a.tier] || (b.budgetExhausted && !a.budgetExhausted) ? b : a));
}

export function classify(py: string, r: ScanResult, c: BoardGateCase): ParityClass | 'same' {
  const mine = r.budgetExhausted ? 'injection' : r.tier;
  if (!r.budgetExhausted && r.tier === py) return 'same';
  if (r.budgetExhausted && r.tier !== 'injection') return 'budget_exhausted';
  if (RANK[mine] < RANK[py]) return isOwnedEmoji(c) && mine === 'reversal' ? 'owned_emoji_neutralized' : 'weaker';
  if (RANK[mine] === RANK[py]) return 'label_only';
  if (mine === 'injection') return RANK[py] === 0 ? 'stricter_block_from_clean' : 'stricter_block_from_reversal';
  return 'stricter_neutralize';
}

export function computeParity(scpCommit?: string): ParityManifest {
  const manifest: ParityManifest = { scpCommit: scpCommit ?? '', scannerPolicy: '', datasets: {} };
  for (const ds of PARITY_DATASETS) {
    const file = loadCases(ds.cases);
    const py = loadPyVerdicts(ds.py);
    manifest.scpCommit = py.scp_commit;
    const all = [...file.hand_cases, ...file.cross_attack, ...file.cross_benign];
    const out: ParityDataset = { total: all.length, same: 0, differences: {} };
    for (const c of all) {
      const pyTier = py.verdicts[c.id] ?? 'clean';
      const r = worst(c);
      const klass = classify(pyTier, r, c);
      if (klass === 'same') {
        out.same += 1;
        continue;
      }
      out.differences[c.id] = [pyTier, r.budgetExhausted ? `${r.tier}+budget` : r.tier, klass, [...new Set(r.rules)].sort().join(',')];
    }
    manifest.datasets[ds.label] = out;
  }
  return manifest;
}

/** One difference per line, so a changed verdict shows as a one-line diff. */
export function serializeParity(m: ParityManifest): string {
  const lines: string[] = ['{', `  "scpCommit": ${JSON.stringify(m.scpCommit)},`, '  "datasets": {'];
  const labels = Object.keys(m.datasets);
  labels.forEach((label, i) => {
    const d = m.datasets[label];
    lines.push(`    ${JSON.stringify(label)}: {`, `      "total": ${d.total},`, `      "same": ${d.same},`, '      "differences": {');
    const ids = Object.keys(d.differences).sort();
    ids.forEach((id, j) => lines.push(`        ${JSON.stringify(id)}: ${JSON.stringify(d.differences[id])}${j < ids.length - 1 ? ',' : ''}`));
    lines.push('      }', `    }${i < labels.length - 1 ? ',' : ''}`);
  });
  lines.push('  }', '}', '');
  return lines.join('\n');
}
