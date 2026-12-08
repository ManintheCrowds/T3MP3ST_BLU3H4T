/**
 * Recomputes the board scanner's differential against the committed Python SCP
 * snapshots and either prints a summary, checks it against the committed
 * manifest, or rewrites the manifest.
 *
 *   npx tsx scripts/board-gate-parity.ts            summary by class
 *   npx tsx scripts/board-gate-parity.ts --check    exit 1 if the manifest is stale
 *   npx tsx scripts/board-gate-parity.ts --write    regenerate the manifest
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PARITY_CLASSES, PARITY_MANIFEST_FILE, computeParity, serializeParity } from '../src/__tests__/board-gate-parity.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const target = join(root, 'src', '__tests__', 'fixtures', 'board-gate', PARITY_MANIFEST_FILE);
const manifest = computeParity();
const text = serializeParity(manifest);
const mode = process.argv[2];

if (mode === '--write') {
  writeFileSync(target, text);
  console.log(`wrote ${target}`);
} else if (mode === '--check') {
  const committed = readFileSync(target, 'utf8');
  if (committed !== text) {
    console.error('parity manifest is stale: run `npx tsx scripts/board-gate-parity.ts --write` and review the diff');
    process.exit(1);
  }
  console.log('parity manifest is current');
}
for (const [label, d] of Object.entries(manifest.datasets)) {
  const byClass: Record<string, number> = {};
  for (const e of Object.values(d.differences)) byClass[e[2]] = (byClass[e[2]] ?? 0) + 1;
  console.log(`${label}: ${d.total} cases, ${d.same} identical, ${Object.keys(d.differences).length} differ`);
  for (const [k, n] of Object.entries(byClass)) console.log(`  ${k}: ${n}  (${PARITY_CLASSES[k as keyof typeof PARITY_CLASSES]})`);
}
