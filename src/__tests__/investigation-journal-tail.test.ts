import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { allowAllGate } from './helpers/board-gates.js';
import { restartStore } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const options = () => ({ missionId: 'mission-1', scope: [] as string[], authority: auth, contentGate: allowAllGate() });

const dirs: string[] = [];
function journalPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-tail-'));
  dirs.push(dir);
  return path.join(dir, 'mission-1.jsonl');
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

describe('a crash-partial last line is repaired before the next append', () => {
  it('does not weld the next event onto the partial line', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await board.addHint({ by: op, text: 'kept' });
    appendFileSync(file, '{"v":1,"seq":2,"at":"2026-12-06T12:00:00.000Z","missionId":"mission-1","type":"hint_ad');

    const reopened = await InvestigationBoard.open(options(), (await restartStore(file)));
    await reopened.addHint({ by: op, text: 'after the crash' });

    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
    expect(lines).toHaveLength(2);
    for (const line of lines) expect(() => JSON.parse(line)).not.toThrow();
    const third = await InvestigationBoard.open(options(), (await restartStore(file)));
    expect(third.events().map((e) => e.seq)).toEqual([1, 2]);
    expect((await third.read(op)).nodes.map((n) => n.label)).toEqual(['kept', 'after the crash']);
  });

  it('ignores an unterminated line even when it parses', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await board.addHint({ by: op, text: 'kept' });
    const [first] = readFileSync(file, 'utf8').split('\n');
    const copy = JSON.parse(first);
    appendFileSync(file, JSON.stringify({ ...copy, seq: 2, nodeId: 'unacked', text: 'never acknowledged' }));
    const reopened = await InvestigationBoard.open(options(), (await restartStore(file)));
    expect(reopened.events()).toHaveLength(1);
  });

  it('truncates a file holding only a partial line', async () => {
    const file = journalPath();
    writeFileSync(file, '{"v":1,"seq":1');
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await board.addHint({ by: op, text: 'first' });
    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0]).e.seq).toBe(1);
  });

  it('leaves a clean journal alone', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await board.addHint({ by: op, text: 'a' });
    const before = readFileSync(file, 'utf8');
    const again = await InvestigationBoard.open(options(), (await restartStore(file)));
    await again.addHint({ by: op, text: 'b' });
    expect(readFileSync(file, 'utf8').startsWith(before)).toBe(true);
  });
});
