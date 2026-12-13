import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, appendFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { BoardError, InvestigationBoard, type BoardOptions } from '../investigation/board.js';
import type { BoardEvent } from '../investigation/events.js';
import { BoardStoreError, MemoryBoardStore, sealJournalLine, validateBoardEvent, type BoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY, restartStore } from './helpers/journal.js';
import { BoardAuthority } from '../investigation/principals.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const reasoner = auth.worker('reasoner');
const workerA = auth.worker('worker-a');
const workerB = auth.worker('worker-b');
const reader = auth.worker('reader');

const dirs: string[] = [];
function journalPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-journal-'));
  dirs.push(dir);
  return path.join(dir, 'mission-1.jsonl');
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

let now = Date.parse('2026-12-06T12:00:00.000Z');
const options = (): BoardOptions => ({
  missionId: 'mission-1',
  scope: ['app.example.invalid'],
  authority: auth,
  assetIds: ['asset-1'],
  claimTtlMs: 1000,
  reasonTtlMs: 1000,
  clock: () => now,
  contentGate: allowAllGate(),
});

async function populate(board: InvestigationBoard) {
  const goal = await board.addGoal({ by: op, text: 'is the login spike hostile' });
  await board.acquireReason(reasoner);
  const intent = await board.proposeIntent({ by: reasoner, text: 'resolve the host', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  await board.releaseReason(reasoner);
  await board.claimIntent({ intentId: intent.id, by: workerA });
  const fact = await board.recordFact({ intentId: intent.id, by: workerA, text: 'resolves to 192.0.2.10' });
  await board.addHint({ by: op, text: 'compare with the backup window', about: fact.id });
  await board.anchor({ nodeId: fact.id, assetId: 'asset-1', by: workerA });
  return { goal, intent, fact };
}

describe('board journal: JSONL store', () => {
  it('writes one validated JSON event per line with owner-only permissions', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await populate(board);
    const lines = readFileSync(file, 'utf8').trimEnd().split('\n');
    expect(lines.length).toBe(board.events().length);
    lines.forEach((line) => {
      const sealed = JSON.parse(line);
      expect(Object.keys(sealed)).toEqual(['e', 'mac']);
      expect(sealed.mac).toMatch(/^[0-9a-f]{64}$/);
      expect(() => validateBoardEvent(sealed.e)).not.toThrow();
    });
    if (process.platform !== 'win32') expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it('rebuilds the same graph after a restart and reopens stale claims', async () => {
    const file = journalPath();
    const first = await InvestigationBoard.open(options(), (await restartStore(file)));
    const { intent } = await populate(first);
    const before = await first.read(reader);

    const second = await InvestigationBoard.open(options(), (await restartStore(file)));
    const after = await second.read(reader);
    expect(after.nodes).toEqual(before.nodes);
    expect(after.edges).toEqual(before.edges);
    expect(after.anchors).toEqual(before.anchors);
    expect(after.intents).toEqual([{ id: intent.id, target: 'app.example.invalid', tool: 'dns_lookup', status: 'open' }]);
    expect(second.events().at(-1)).toMatchObject({ type: 'leases_dropped_on_open', intentIds: [intent.id] });
    expect((await second.claimIntent({ intentId: intent.id, by: workerB })).ok).toBe(true);

    const third = await InvestigationBoard.open(options(), (await restartStore(file)));
    expect(third.events().map((e) => e.seq)).toEqual(third.events().map((_, i) => i + 1));
  });

  it('keeps a concluded intent concluded across a restart', async () => {
    const file = journalPath();
    const first = await InvestigationBoard.open(options(), (await restartStore(file)));
    const { intent } = await populate(first);
    await first.concludeIntent(intent.id, workerA);
    const second = await InvestigationBoard.open(options(), (await restartStore(file)));
    expect((await second.read(reader)).intents[0].status).toBe('concluded');
    expect(second.events().some((e) => e.type === 'leases_dropped_on_open')).toBe(false);
  });

  it('starts empty when the journal does not exist yet', async () => {
    const board = await InvestigationBoard.open(options(), (await restartStore(journalPath())));
    expect(board.events()).toEqual([]);
  });

  it('skips an unterminated final line left by a crash', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await board.addHint({ by: op, text: 'kept' });
    appendFileSync(file, '{"v":1,"seq":2,"at":"2026-12-06T12:00:00.000Z","missionId":"mission-1","type":"hint_ad');
    const reopened = await InvestigationBoard.open(options(), (await restartStore(file)));
    expect(reopened.events()).toHaveLength(1);
  });

  it('fails closed on a corrupt line in the middle', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await board.addHint({ by: op, text: 'first' });
    appendFileSync(file, 'not json\n');
    await board.addHint({ by: op, text: 'second' });
    await expect((await restartStore(file)).load()).rejects.toThrow(/line 2 is not JSON/);
  });

  it('rejects events with unknown types, bad versions or oversized text', () => {
    const good = { v: 1, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'hint_added', nodeId: 'n1', by: op, text: 'x' };
    expect(() => validateBoardEvent(good)).not.toThrow();
    expect(() => validateBoardEvent({ ...good, type: 'shell_exec' })).toThrow(BoardStoreError);
    expect(() => validateBoardEvent({ ...good, v: 2 })).toThrow(/version/);
    expect(() => validateBoardEvent({ ...good, seq: 0 })).toThrow(/seq/);
    expect(() => validateBoardEvent({ ...good, by: { kind: 'human', id: '' } })).toThrow(/principal/);
    expect(() => validateBoardEvent({ ...good, by: { kind: 'admin', id: 'x' } })).toThrow(/principal/);
    expect(() => validateBoardEvent({ ...good, by: { kind: 'human', id: 'x', extra: 1 } })).toThrow(/principal/);
    expect(() => validateBoardEvent({ ...good, text: 'a'.repeat(5000) })).toThrow(/too long/);
    expect(() => validateBoardEvent({ ...good, type: 'intent_claimed', intentId: 'i', by: { kind: 'worker', id: 'w' }, tier: 'none', humanApproved: false })).toThrow(/tier/);
  });

  it('refuses a journal from another mission', async () => {
    const file = journalPath();
    const board = await InvestigationBoard.open(options(), (await restartStore(file)));
    await board.addHint({ by: op, text: 'x' });
    const err = await InvestigationBoard.open({ ...options(), missionId: 'mission-2' }, (await restartStore(file))).catch((e) => e);
    expect(err).toBeInstanceOf(BoardError);
    expect(err.code).toBe('replay_failed');
  });

  it('refuses a journal whose events do not apply', async () => {
    const file = journalPath();
    const orphan: BoardEvent = { v: 1, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'intent_claimed', intentId: 'missing', by: { kind: 'worker', id: 'w' }, tier: 'low', humanApproved: false };
    // Sealed with the store's key, so it verifies and must fail on apply, not be quarantined.
    writeFileSync(file, `${sealJournalLine(TEST_JOURNAL_KEY, '', orphan).line}\n`);
    await expect(InvestigationBoard.open(options(), (await restartStore(file)))).rejects.toThrow(/does not apply/);
  });

  it('refuses out-of-order sequence numbers', async () => {
    const store = new MemoryBoardStore();
    const base = { v: 1 as const, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'hint_added' as const, by: { kind: 'human' as const, id: 'operator-a' }, text: 'x' };
    await store.append([{ ...base, seq: 2, nodeId: 'a' }, { ...base, seq: 2, nodeId: 'b' }]);
    await expect(InvestigationBoard.open(options(), store)).rejects.toThrow(/out of order/);
  });
});

describe('board journal: store failures', () => {
  it('refuses later writes once the journal could not be written', async () => {
    let fail = false;
    const inner = new MemoryBoardStore();
    const flaky: BoardStore = {
      load: () => inner.load(),
      append: async (events) => {
        if (fail) throw new Error('disk full');
        await inner.append(events);
      },
    };
    const board = await InvestigationBoard.open(options(), flaky);
    await board.addHint({ by: op, text: 'saved' });
    fail = true;
    const err = await board.addHint({ by: op, text: 'lost' }).catch((e) => e);
    expect(err.code).toBe('store_failed');
    fail = false;
    const again = await board.addHint({ by: op, text: 'refused' }).catch((e) => e);
    expect(again.code).toBe('store_failed');
    expect(await inner.load()).toHaveLength(1);
  });

  it('persists timeout reaping so a replay sees the reopen', async () => {
    const store = new MemoryBoardStore();
    const board = await InvestigationBoard.open(options(), store);
    const { intent } = await populate(board);
    now += 2000;
    expect(await board.reap()).toEqual([intent.id]);
    const types = (await store.load()).map((r) => r.event.type);
    expect(types).toContain('intent_expired');
    const reopened = await InvestigationBoard.open(options(), store);
    expect(reopened.events().some((e) => e.type === 'leases_dropped_on_open')).toBe(false);
  });
});
