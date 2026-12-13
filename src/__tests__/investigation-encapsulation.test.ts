import { describe, expect, it } from 'vitest';
import * as root from '../index.js';
import { InvestigationBoard } from '../investigation/board.js';
import { BoardAuthority } from '../investigation/principals.js';
import { MemoryBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';

const SECRET_TEXT = 'operator note canary-7f3a';

async function seeded() {
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate() });
  await board.addHint({ by: op, text: SECRET_TEXT });
  return { board, op };
}

describe('board internals are not reachable', () => {
  it('the root module does not export the raw graph', () => {
    expect(Object.keys(root)).not.toContain('InvestigationGraph');
  });

  it('state and write paths are true private fields, not reachable by a cast', async () => {
    const { board } = await seeded();
    const loose = board as unknown as Record<string, unknown>;
    for (const name of ['graph', 'journal', 'intents', 'claims', 'reasonLock', 'commit', 'apply', 'replayFrom', 'stamp', 'snapshot', 'content', 'store']) {
      expect(loose[name], name).toBeUndefined();
    }
    expect(Object.keys(board)).toEqual(['missionId']);
  });

  it('a subclass cannot reach the write path either', async () => {
    class Sneaky extends InvestigationBoard {
      poke(): unknown {
        return (this as unknown as { commit?: unknown; apply?: unknown }).commit ?? (this as unknown as { apply?: unknown }).apply;
      }
    }
    const auth = new BoardAuthority();
    const sneaky = new Sneaky({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate() });
    expect(sneaky.poke()).toBeUndefined();
  });

  it('replay cannot be re-run on an open board', async () => {
    const auth = new BoardAuthority();
    const store = new MemoryBoardStore();
    const board = await InvestigationBoard.open({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate() }, store);
    expect((board as unknown as { replayFrom?: unknown }).replayFrom).toBeUndefined();
  });
});

describe('events() returns metadata only', () => {
  it('never includes free text, only its length', async () => {
    const { board } = await seeded();
    const events = board.events();
    expect(JSON.stringify(events)).not.toContain('canary-7f3a');
    expect(events[0]).toMatchObject({ type: 'hint_added', seq: 1, textLength: SECRET_TEXT.length, by: { kind: 'human', id: 'operator-a' } });
    expect(events[0]).not.toHaveProperty('text');
  });

  it('returns frozen copies', async () => {
    const { board } = await seeded();
    const [first] = board.events();
    expect(Object.isFrozen(first)).toBe(true);
    expect(board.events()[0]).not.toBe(first);
  });
});
