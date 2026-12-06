import { describe, expect, it, vi } from 'vitest';

// Shrink the journal line limit so a normal-sized write exceeds it.
vi.mock('../investigation/store.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../investigation/store.js')>();
  return { ...actual, MAX_JOURNAL_LINE_BYTES: 400 };
});

const { BoardError, InvestigationBoard } = await import('../investigation/board.js');
const { BoardAuthority } = await import('../investigation/principals.js');
const { MemoryBoardStore } = await import('../investigation/store.js');
const { allowAllGate } = await import('./helpers/board-gates.js');

describe('an oversized event fails only its own call', () => {
  it('refuses before apply, journals nothing and keeps reads and writes working', async () => {
    const auth = new BoardAuthority();
    const op = auth.human('operator-a');
    const store = new MemoryBoardStore();
    const board = await InvestigationBoard.open({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate() }, store);
    const err = await board.addHint({ by: op, text: 'x'.repeat(600) }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(BoardError);
    expect((err as InstanceType<typeof BoardError>).code).toBe('bad_input');
    expect((await board.read(op)).nodes).toHaveLength(0);
    await board.addHint({ by: op, text: 'small' });
    expect((await board.read(op)).nodes.map((n) => n.label)).toEqual(['small']);
    expect((await store.load()).map((r) => r.event.seq)).toEqual([1]);
  });
});
