#!/usr/bin/env node
/**
 * Reproducible mutation run for the SCP board gate (TW S4 / Auditor M4).
 *
 *   node scripts/mutation-run.mjs                 run every mutant
 *   node scripts/mutation-run.mjs --list          list the mutants
 *   node scripts/mutation-run.mjs --only S13,L2   run some
 *   node scripts/mutation-run.mjs --jobs 3        parallel workers (each mutates its own copy)
 *   node scripts/mutation-run.mjs --json out.json write the report
 *   node scripts/mutation-run.mjs --strict        exit 1 if a survivor has no justification
 *
 * How it works: the source tree is copied to a scratch directory per worker
 * (node_modules is symlinked), one mutant at a time is applied there, and the
 * security test files are run with `vitest --bail 1`. A mutant is KILLED when
 * that run fails (or times out) and SURVIVED when it passes. The working tree
 * is never modified. The unmutated copy must pass first, or the run aborts.
 * board-gate-parity.test.ts is left out: it pins verdicts, so almost any
 * scanner change fails it, which would credit a kill to the manifest and not
 * to a security test. Journal tests (store locking) are left out for speed.
 */
import { spawn } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AUDITOR_R1_SURVIVORS, MUTANTS } from './mutation-mutants.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const args = process.argv.slice(2);
const flag = (name) => { const i = args.indexOf(name); return i < 0 ? undefined : args[i + 1]; };

const TEST_FILE_RE = /^(board-|investigation-|ledger-|scp-|evidence-vault|detection-correlated).*\.test\.ts$/;
const EXCLUDED = new Set(['board-gate-parity.test.ts', 'investigation-board-docs.test.ts']); // the docs test reads files outside src and docs
// Journal locking and file-permission tests exercise the store, not the content gate, and take most of the run time.
const EXCLUDED_RE = /^investigation-journal-/;
const TIMEOUT_MS = Number(flag('--timeout') ?? 240_000);

const testFiles = readdirSync(join(root, 'src', '__tests__')).filter((f) => TEST_FILE_RE.test(f) && !EXCLUDED.has(f) && !EXCLUDED_RE.test(f)).sort().map((f) => `src/__tests__/${f}`);

if (args.includes('--list')) {
  for (const mu of MUTANTS) console.log(`${mu.id.padEnd(6)} ${mu.named ? '*' : ' '} ${mu.file}  ${mu.desc}`);
  console.log(`${MUTANTS.length} mutants (* = named in the PR #11 request / Auditor r1). Test files: ${testFiles.length}`);
  process.exit(0);
}

const only = flag('--only')?.split(',');
const selected = only ? MUTANTS.filter((mu) => only.includes(mu.id)) : MUTANTS;
const jobs = Math.max(1, Number(flag('--jobs') ?? 2));

function makeCopy() {
  const dir = mkdtempSync(join(tmpdir(), 'mutation-'));
  for (const entry of ['src', 'docs', 'package.json', 'tsconfig.json']) cpSync(join(root, entry), join(dir, entry), { recursive: true });
  symlinkSync(join(root, 'node_modules'), join(dir, 'node_modules'));
  return dir;
}

function runTests(dir) {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn(process.execPath, [join(dir, 'node_modules', 'vitest', 'vitest.mjs'), 'run', '--bail', '1', '--reporter=default', ...testFiles], { cwd: dir, env: { ...process.env, CI: '1', FORCE_COLOR: '0' } });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    const timer = setTimeout(() => child.kill('SIGKILL'), TIMEOUT_MS);
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      const failed = [...out.matchAll(/FAIL\s+(src\/__tests__\/\S+\.test\.ts)/g)].map((x) => x[1]);
      resolve({ code, timedOut: signal === 'SIGKILL', ms: Date.now() - started, firstFailure: failed[0], out });
    });
  });
}

function apply(dir, mutant) {
  const originals = new Map();
  for (const e of mutant.edits) {
    const path = join(dir, e.file);
    const src = originals.get(path) ?? readFileSync(path, 'utf8');
    originals.set(path, src);
    const current = readFileSync(path, 'utf8');
    const count = current.split(e.from).length - 1;
    if (count !== 1) throw new Error(`mutant ${mutant.id}: pattern occurs ${count} times in ${e.file} (need exactly 1)`);
    writeFileSync(path, current.replace(e.from, () => e.to));
  }
  return () => { for (const [path, src] of originals) writeFileSync(path, src); };
}

const results = [];
let next = 0;
const copies = [];

async function worker() {
  const dir = makeCopy();
  copies.push(dir);
  if (copies.length === 1) {
    const base = await runTests(dir);
    if (base.code !== 0) {
      console.error(`baseline (unmutated) run failed in ${base.firstFailure ?? 'unknown file'}; aborting\n${base.out.slice(-2000)}`);
      process.exit(2);
    }
    console.log(`baseline passed (${testFiles.length} test files, ${(base.ms / 1000).toFixed(1)} s)`);
  }
  while (next < selected.length) {
    const mutant = selected[next++];
    const restore = apply(dir, mutant);
    let r;
    try {
      r = await runTests(dir);
    } finally {
      restore();
    }
    const status = r.code === 0 ? 'SURVIVED' : r.timedOut ? 'KILLED (timeout)' : 'KILLED';
    results.push({ id: mutant.id, justification: mutant.justification, desc: mutant.desc, file: mutant.file, named: Boolean(mutant.named), status, killedBy: r.code === 0 ? undefined : r.firstFailure, seconds: Math.round(r.ms / 100) / 10 });
    console.log(`${mutant.id.padEnd(6)} ${status.padEnd(17)} ${r.firstFailure ?? ''}`);
  }
}

// The baseline must pass before any other worker mutates, so start worker 1 first.
const first = worker();
await new Promise((r) => setTimeout(r, 500));
await Promise.all([first, ...Array.from({ length: jobs - 1 }, () => worker())]);
for (const dir of copies) rmSync(dir, { recursive: true, force: true });

results.sort((a, b) => MUTANTS.findIndex((x) => x.id === a.id) - MUTANTS.findIndex((x) => x.id === b.id));
const killed = results.filter((r) => r.status.startsWith('KILLED')).length;
const survived = results.filter((r) => r.status === 'SURVIVED');
const unjustified = survived.filter((r) => !r.justification);
const namedResults = results.filter((r) => r.named);
console.log(`\n${killed} of ${results.length} mutants killed, ${survived.length} survived (${survived.length - unjustified.length} justified as equivalent, ${unjustified.length} unjustified).`);
console.log(`Named mutants: ${namedResults.filter((r) => r.status.startsWith('KILLED')).length} of ${namedResults.length} killed.`);
console.log(`Auditor r1 survivors still surviving: ${AUDITOR_R1_SURVIVORS.filter((id) => results.find((r) => r.id === id)?.status === 'SURVIVED').length} of ${AUDITOR_R1_SURVIVORS.length}.`);
for (const s of survived) console.log(`  SURVIVED ${s.id}: ${s.desc}${s.justification ? `\n      justification: ${s.justification}` : '   <-- UNJUSTIFIED'}`);
const report = flag('--json');
if (report) writeFileSync(report, `${JSON.stringify({ at: new Date().toISOString(), mutants: results.length, killed, survived: survived.map((s) => s.id), unjustified: unjustified.map((s) => s.id), testFiles: testFiles.length, results }, null, 2)}\n`);
process.exit(unjustified.length > 0 && args.includes('--strict') ? 1 : 0);
