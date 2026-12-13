import { appendFileSync, copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { InvestigationBoard, type BoardOptions } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { JsonlBoardStore, headSeal } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY, restartStore } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const reasoner = auth.worker('reasoner');
const worker = auth.worker('worker-a');
const base = (): BoardOptions => ({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate() });

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});
function journalPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-head-'));
  dirs.push(dir);
  return path.join(dir, 'j.jsonl');
}
const lines = (file: string) => readFileSync(file, 'utf8').trimEnd().split('\n');

/** Writes a journal that ends with a concluded intent, then closes the board. Returns the path. */
async function concludedJournal(): Promise<string> {
  const file = journalPath();
  const board = await InvestigationBoard.open(base(), await restartStore(file));
  const goal = await board.addGoal({ by: op, text: 'find the cause' });
  await board.acquireReason(reasoner);
  const intent = await board.proposeIntent({ by: reasoner, text: 'resolve the host', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  await board.releaseReason(reasoner);
  await board.claimIntent({ intentId: intent.id, by: worker });
  await board.concludeIntent(intent.id, worker);
  await board.close();
  return file;
}

describe('sealed journal head', () => {
  it('is written after every append, mode 0600, with a seal over the count and last MAC', async () => {
    const file = await concludedJournal();
    const head = JSON.parse(readFileSync(`${file}.head`, 'utf8'));
    const all = lines(file);
    expect(head.count).toBe(all.length);
    expect(head.mac).toBe(JSON.parse(all[all.length - 1] as string).mac);
    expect(head.seal).toBe(headSeal(TEST_JOURNAL_KEY, head.count, head.mac));
    expect(statSync(`${file}.head`).mode & 0o777).toBe(0o600);
  });

  it('refuses a journal with whole records cut off the end (dropping the last intent_finished)', async () => {
    const file = await concludedJournal();
    const all = lines(file);
    expect(JSON.parse(all[all.length - 1] as string).e.type).toBe('intent_finished');
    writeFileSync(file, `${all.slice(0, -1).join('\n')}\n`);
    await expect(InvestigationBoard.open(base(), await restartStore(file))).rejects.toThrow(/shorter than its sealed head/);
  });

  it('refuses a journal cut back to an earlier backup', async () => {
    const file = await concludedJournal();
    const all = lines(file);
    writeFileSync(file, `${all.slice(0, 2).join('\n')}\n`);
    await expect(InvestigationBoard.open(base(), await restartStore(file))).rejects.toThrow(/shorter than its sealed head/);
  });

  it('refuses a journal whose record at the head position was swapped', async () => {
    const file = await concludedJournal();
    const other = await concludedJournal(); // a different run: same length, different MACs
    copyFileSync(other, file);
    await expect(InvestigationBoard.open(base(), await restartStore(file))).rejects.toThrow(/does not match its sealed head/);
  });

  it('refuses an edited head and a head sealed under another key', async () => {
    const file = await concludedJournal();
    const head = JSON.parse(readFileSync(`${file}.head`, 'utf8'));
    writeFileSync(`${file}.head`, `${JSON.stringify({ ...head, count: head.count - 1 })}\n`);
    await expect(InvestigationBoard.open(base(), await restartStore(file))).rejects.toThrow(/head does not verify/);

    writeFileSync(`${file}.head`, `${JSON.stringify({ ...head, seal: headSeal(Buffer.alloc(32, 9), head.count, head.mac) })}\n`);
    await expect(InvestigationBoard.open(base(), await restartStore(file))).rejects.toThrow(/head does not verify/);

    writeFileSync(`${file}.head`, 'not json');
    await expect(InvestigationBoard.open(base(), await restartStore(file))).rejects.toThrow(/head does not verify/);
  });

  it('a wrong key is now a start-up error, not an empty board (TW N-8)', async () => {
    const file = await concludedJournal();
    await restartStore(file); // release the lock
    const wrong = new JsonlBoardStore(file, { key: Buffer.alloc(32, 9) });
    await expect(InvestigationBoard.open(base(), wrong)).rejects.toThrow(/wrong key/);
  });

  it('does not misread a crash-partial last line as a cut', async () => {
    const file = await concludedJournal();
    appendFileSync(file, '{"e":{"v":1,"seq":99'); // never acknowledged, no newline
    const board = await InvestigationBoard.open(base(), await restartStore(file));
    expect(board.quarantined()).toEqual([]);
    expect(board.events().at(-1)?.type).toBe('intent_finished');
  });

  it('accepts a journal that is longer than its head (crash between append and head write) and catches up', async () => {
    const file = journalPath();
    const first = await InvestigationBoard.open(base(), await restartStore(file));
    await first.addGoal({ by: op, text: 'one' });
    copyFileSync(`${file}.head`, `${file}.head.saved`);
    await first.addGoal({ by: op, text: 'two' });
    await first.close();
    copyFileSync(`${file}.head.saved`, `${file}.head`); // the head is one record behind
    const board = await InvestigationBoard.open(base(), await restartStore(file));
    expect(board.events()).toHaveLength(2);
    await board.addGoal({ by: op, text: 'three' });
    await board.close();
    expect(JSON.parse(readFileSync(`${file}.head`, 'utf8')).count).toBe(3);
  });

  it('writes a missing head on open when every record verifies', async () => {
    const file = await concludedJournal();
    rmSync(`${file}.head`);
    const board = await InvestigationBoard.open(base(), await restartStore(file));
    expect(board.quarantined()).toEqual([]);
    expect(JSON.parse(readFileSync(`${file}.head`, 'utf8')).count).toBe(lines(file).length);
  });

  it('does not write a head over a journal with unverified records', async () => {
    const file = await concludedJournal();
    rmSync(`${file}.head`);
    const all = lines(file);
    const first = JSON.parse(all[0] as string);
    first.e.text = 'edited';
    all[0] = JSON.stringify(first);
    writeFileSync(file, `${all.join('\n')}\n`);
    const board = await InvestigationBoard.open(base(), await restartStore(file));
    expect(board.quarantined().length).toBeGreaterThan(0);
    expect(existsSync(`${file}.head`)).toBe(false);
  });

  it('refuses a head that is a symlink', async () => {
    const file = await concludedJournal();
    const target = `${file}.elsewhere`;
    copyFileSync(`${file}.head`, target);
    rmSync(`${file}.head`);
    symlinkSync(target, `${file}.head`);
    await expect(InvestigationBoard.open(base(), await restartStore(file))).rejects.toThrow(/symlink/);
  });
});
