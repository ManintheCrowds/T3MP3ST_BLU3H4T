/**
 * Tests aimed at specific mutants found in review: each fails if the
 * named safeguard is removed.
 */
import { mkdtempSync, promises as fsp, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { InvestigationBoard, MAX_BOARD_TEXT_LENGTH } from '../investigation/board.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import type { BoardEvent } from '../investigation/events.js';
import { exportBoardMermaid } from '../investigation/export.js';
import { LeaseTable } from '../investigation/lease.js';
import { BoardAuthority } from '../investigation/principals.js';
import { MAX_JOURNAL_LINE_BYTES, MemoryBoardStore, type JournalRecord } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { restartStore } from './helpers/journal.js';

const dirs: string[] = [];
function journalPath(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'board-mutants-'));
  dirs.push(dir);
  return path.join(dir, 'j.jsonl');
}
afterEach(() => {
  vi.restoreAllMocks();
  while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

function boardWith(extra: Record<string, unknown> = {}) {
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const a = auth.worker('worker-a');
  const b = auth.worker('worker-b');
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), ...extra });
  return { board, auth, op, a, b };
}

describe('serialization queue', () => {
  it('persists concurrent writes in sequence order even when appends finish out of order', async () => {
    const order: number[] = [];
    let call = 0;
    class SlowStore extends MemoryBoardStore {
      override async append(events: readonly BoardEvent[]): Promise<void> {
        // The first append is slow; without the queue, later ones would land first.
        const delay = call++ === 0 ? 60 : 0;
        await new Promise((resolve) => setTimeout(resolve, delay));
        order.push(...events.map((e) => e.seq));
        await super.append(events);
      }
    }
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const board = await InvestigationBoard.open({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate() }, new SlowStore());
    const writes: Promise<unknown>[] = [];
    for (let i = 0; i < 4; i++) {
      writes.push(board.addHint({ by: op, text: `hint ${i}` }));
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    await Promise.all(writes);
    expect(order).toEqual([1, 2, 3, 4]);
  });
});

describe('lease heartbeat boundary', () => {
  it('a heartbeat exactly at expiry fails; one tick earlier succeeds', () => {
    let now = 1_000;
    const table = new LeaseTable({ ttlMs: 500, clock: () => now });
    table.acquire('k', 'a');
    now = 1_499;
    expect(table.heartbeat('k', 'a').expiresAt).toBe(1_999);
    now = 1_999;
    expect(() => table.heartbeat('k', 'a')).toThrow(/expired/);
  });
});

describe('reason lock journaling', () => {
  it('journals reason_acquired, and replay depends on it', async () => {
    const { board, a } = boardWith();
    await board.acquireReason(a);
    expect(board.events().map((e) => e.type)).toContain('reason_acquired');
    // Replay quarantines a proposal with no journaled reason_acquired before it.
    const records: JournalRecord[] = [
      { verified: true, event: { v: 1, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'goal_added', nodeId: 'g1', by: { kind: 'human', id: 'operator-a' }, text: 'g' } },
      { verified: true, event: { v: 1, seq: 2, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'intent_proposed', nodeId: 'i1', by: { kind: 'worker', id: 'worker-a' }, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [{ nodeId: 'g1', edge: 'spawns' }] } },
    ];
    const replayed = await InvestigationBoard.open({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: new BoardAuthority(), contentGate: allowAllGate() }, { append: async () => undefined, load: async () => records });
    expect(replayed.quarantined()).toEqual([{ seq: 2, type: 'intent_proposed', reason: 'reason_lock' }]);
  });
});

describe('Mermaid id sanitiser', () => {
  it('keeps only letters and digits of a node id', () => {
    const text = exportBoardMermaid({
      missionId: 'm',
      generatedAt: 'x',
      contentGate: 'configured',
      nodes: [{ id: 'ab"]; click x "javascript', kind: 'goal' }],
      edges: [],
      anchors: [],
      intents: [],
    });
    expect(text).toContain('"goal abclickx"');
    expect(text).not.toContain('javascript');
    expect(text).not.toContain('"]; ');
  });
});

describe('journal durability', () => {
  it('fsyncs every append', async () => {
    const probe = await fsp.open(path.join(tmpdir(), `fh-probe-${process.pid}`), 'w');
    const proto = Object.getPrototypeOf(probe) as { sync: () => Promise<void> };
    await probe.close();
    await fsp.unlink(path.join(tmpdir(), `fh-probe-${process.pid}`));
    const sync = vi.spyOn(proto, 'sync');
    const auth = new BoardAuthority();
    const board = await InvestigationBoard.open({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate() }, await restartStore(journalPath()));
    sync.mockClear();
    await board.addHint({ by: auth.human('operator-a'), text: 'durable' });
    expect(sync).toHaveBeenCalled();
  });

  it('refuses an oversized line on load before parsing it', async () => {
    const file = journalPath();
    writeFileSync(file, `${'x'.repeat(MAX_JOURNAL_LINE_BYTES + 1_024)}\n`);
    await expect((await restartStore(file)).load()).rejects.toThrow(/too large/);
  });
});

describe('board-level reap ordering', () => {
  it('journals expiries oldest first, whatever order the claims were made in', async () => {
    let now = Date.parse('2026-12-06T12:00:00.000Z');
    const { board, op, a, b } = boardWith({ claimTtlMs: 1_000, clock: () => now, limits: { writesPerWindow: 1_000 } });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(a);
    const first = await board.proposeIntent({ by: a, text: 'one', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    const second = await board.proposeIntent({ by: a, text: 'two', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    await board.releaseReason(a);
    expect((await board.claimIntent({ intentId: second.id, by: b })).ok).toBe(true);
    now += 100;
    expect((await board.claimIntent({ intentId: first.id, by: a })).ok).toBe(true);
    now += 400;
    await board.heartbeatIntent(second.id, b); // second now expires after first
    now += 2_000;
    expect(await board.reap()).toEqual([first.id, second.id]);
  });
});

describe('board-level input checks', () => {
  it('refuses text over the cap before the gate sees it', async () => {
    let calls = 0;
    const gate: BoardContentGate = {
      inspectWrite: async (w) => {
        calls++;
        return { action: 'allow', text: w.text };
      },
      inspectRead: async (r) => ({ action: 'allow', view: r.view }),
    };
    const { board, op } = boardWith({ contentGate: gate });
    await expect(board.addHint({ by: op, text: 'x'.repeat(MAX_BOARD_TEXT_LENGTH + 1) })).rejects.toMatchObject({ code: 'bad_input' });
    expect(calls).toBe(0);
    await board.addHint({ by: op, text: 'x'.repeat(MAX_BOARD_TEXT_LENGTH) });
    expect(calls).toBe(1);
  });

  it('refuses a hint about another hint', async () => {
    const { board, op } = boardWith();
    const hint = await board.addHint({ by: op, text: 'first' });
    await expect(board.addHint({ by: op, text: 'second', about: hint.id })).rejects.toMatchObject({ code: 'illegal' });
  });
});

describe('default clocks', () => {
  it('a LeaseTable without a clock uses current time', () => {
    const table = new LeaseTable({ ttlMs: 60_000 });
    const lease = table.acquire('k', 'a');
    expect(Math.abs(lease.acquiredAt - Date.now())).toBeLessThan(5_000);
    expect(lease.expiresAt - lease.acquiredAt).toBe(60_000);
  });

  it('a board without a clock stamps current time and expires leases by it', async () => {
    const { board, op, a } = boardWith({ claimTtlMs: 60_000 });
    await board.addHint({ by: op, text: 'now' });
    expect(Math.abs(Date.parse(board.events()[0].at) - Date.now())).toBeLessThan(5_000);
    const lease = await board.acquireReason(a);
    expect(Math.abs(Date.parse(lease.expiresAt) - Date.parse(lease.acquiredAt) - 5 * 60_000)).toBeLessThan(5);
  });
});
