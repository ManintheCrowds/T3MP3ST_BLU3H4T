/**
 * Every public InvestigationBoard method is classified here. A new method
 * fails this test until someone decides how it relates to the content gate.
 *
 *   GATED_WRITE  free text goes through inspectWrite before it is stored
 *   GATED_READ   board content leaves only through inspectRead
 *   STRUCTURAL   no free text in or out; checked by grammar, leases, scope
 *   EXEMPT       no content path at all (reason given)
 */
import { describe, expect, it } from 'vitest';
import { InvestigationBoard } from '../investigation/board.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import { BoardAuthority, type Principal } from '../investigation/principals.js';

type Kind = 'GATED_WRITE' | 'GATED_READ' | 'STRUCTURAL' | { EXEMPT: string };

const CLASSIFICATION: Record<string, Kind> = {
  addGoal: 'GATED_WRITE',
  proposeIntent: 'GATED_WRITE',
  recordFact: 'GATED_WRITE',
  addHint: 'GATED_WRITE',
  read: 'GATED_READ',
  export: 'GATED_READ',
  claimIntent: 'STRUCTURAL',
  heartbeatIntent: 'STRUCTURAL',
  releaseIntent: 'STRUCTURAL',
  concludeIntent: 'STRUCTURAL',
  linkFinding: 'STRUCTURAL',
  anchor: 'STRUCTURAL',
  acquireReason: 'STRUCTURAL',
  heartbeatReason: 'STRUCTURAL',
  releaseReason: 'STRUCTURAL',
  reap: 'STRUCTURAL',
  events: { EXEMPT: 'metadata only: type, seq, ids and text length, never text' },
  quarantined: { EXEMPT: 'seq, type and reason of skipped journal records, never text' },
  close: { EXEMPT: 'releases the store; reads and writes nothing' },
};

/** Static members. open() replays the journal through inspectWrite (see investigation-replay.test.ts). */
const STATIC_CLASSIFICATION: Record<string, Kind> = { open: 'GATED_WRITE' };

/** Methods on `proto` that are not classified (the test's failure signal). */
function unclassified(proto: object): string[] {
  return Object.getOwnPropertyNames(proto).filter((name) => name !== 'constructor' && !(name in CLASSIFICATION));
}

interface Counting {
  gate: BoardContentGate;
  writes: string[];
  reads: number;
}

function countingGate(): Counting {
  const c: Counting = {
    writes: [],
    reads: 0,
    gate: {
      inspectWrite: async (w) => {
        c.writes.push(w.text);
        return { action: 'allow', text: w.text };
      },
      inspectRead: async (r) => {
        c.reads++;
        return { action: 'allow', view: r.view };
      },
    },
  };
  return c;
}

async function fixture(BoardClass: typeof InvestigationBoard = InvestigationBoard) {
  const counting = countingGate();
  const auth = new BoardAuthority();
  const op = auth.human('operator-a');
  const w = auth.worker('worker-a');
  const board = new BoardClass({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: counting.gate, assetIds: ['asset-1'] });
  const goal = await board.addGoal({ by: op, text: 'seed goal' });
  await board.acquireReason(w);
  const intent = await board.proposeIntent({ by: w, text: 'seed intent', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  if (!(await board.claimIntent({ intentId: intent.id, by: w })).ok) throw new Error('seed claim failed');
  counting.writes.length = 0;
  counting.reads = 0;
  return { board, counting, op, w, goal, intent };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;

const GATED_WRITE_CALLS: Record<string, (f: Fixture, text: string) => Promise<unknown>> = {
  addGoal: (f, text) => f.board.addGoal({ by: f.op, text }),
  proposeIntent: (f, text) => f.board.proposeIntent({ by: f.w, text, target: 'app.example.invalid', tool: 'dns_lookup', from: [f.goal.id] }),
  recordFact: (f, text) => f.board.recordFact({ intentId: f.intent.id, by: f.w, text }),
  addHint: (f, text) => f.board.addHint({ by: f.op, text }),
};

const GATED_READ_CALLS: Record<string, (f: Fixture) => Promise<unknown>> = {
  read: (f) => f.board.read(f.op),
  export: (f) => f.board.export(f.op, 'json'),
};

const STRUCTURAL_CALLS: Record<string, (f: Fixture) => Promise<unknown>> = {
  claimIntent: (f) => f.board.claimIntent({ intentId: f.intent.id, by: f.w }),
  heartbeatIntent: (f) => f.board.heartbeatIntent(f.intent.id, f.w),
  linkFinding: (f) => f.board.linkFinding({ intentId: f.intent.id, by: f.w, findingRef: 'finding-1' }),
  anchor: (f) => f.board.anchor({ nodeId: f.goal.id, assetId: 'asset-1', by: f.w }),
  heartbeatReason: (f) => f.board.heartbeatReason(f.w),
  releaseReason: (f) => f.board.releaseReason(f.w),
  acquireReason: (f) => f.board.acquireReason(f.w),
  releaseIntent: (f) => f.board.releaseIntent(f.intent.id, f.w),
  concludeIntent: (f) => f.board.concludeIntent(f.intent.id, f.w),
  reap: (f) => f.board.reap(),
};

/** True when a write method sent exactly the caller's text to inspectWrite. */
async function writeIsGated(name: string, BoardClass?: typeof InvestigationBoard): Promise<boolean> {
  const f = await fixture(BoardClass);
  const text = `coverage probe for ${name}`;
  await GATED_WRITE_CALLS[name](f, text);
  return f.counting.writes.includes(text);
}

describe('content gate coverage of public board methods', () => {
  it('classifies every public method', () => {
    expect(unclassified(InvestigationBoard.prototype)).toEqual([]);
    for (const name of Object.keys(CLASSIFICATION)) expect(typeof (InvestigationBoard.prototype as unknown as Record<string, unknown>)[name], name).toBe('function');
  });

  it('classifies every static method', () => {
    const statics = Object.getOwnPropertyNames(InvestigationBoard).filter((name) => !['length', 'name', 'prototype'].includes(name));
    expect(statics.sort()).toEqual(Object.keys(STATIC_CLASSIFICATION).sort());
  });

  it('every method has a probe matching its class', () => {
    for (const [name, kind] of Object.entries(CLASSIFICATION)) {
      if (kind === 'GATED_WRITE') expect(GATED_WRITE_CALLS[name], name).toBeDefined();
      if (kind === 'GATED_READ') expect(GATED_READ_CALLS[name], name).toBeDefined();
      if (kind === 'STRUCTURAL') expect(STRUCTURAL_CALLS[name], name).toBeDefined();
      if (typeof kind === 'object') expect(kind.EXEMPT.length, name).toBeGreaterThan(10);
    }
  });

  for (const name of Object.keys(GATED_WRITE_CALLS)) {
    it(`GATED_WRITE ${name} sends its text through inspectWrite`, async () => {
      expect(await writeIsGated(name)).toBe(true);
    });
  }

  for (const [name, call] of Object.entries(GATED_READ_CALLS)) {
    it(`GATED_READ ${name} goes through inspectRead`, async () => {
      const f = await fixture();
      await call(f);
      expect(f.counting.reads).toBe(1);
    });
  }

  for (const [name, call] of Object.entries(STRUCTURAL_CALLS)) {
    it(`STRUCTURAL ${name} carries no text to the gate`, async () => {
      const f = await fixture();
      await call(f).catch(() => undefined);
      expect(f.counting.writes).toEqual([]);
    });
  }

  it('EXEMPT events() and quarantined() never expose text', async () => {
    const f = await fixture();
    await f.board.addHint({ by: f.op, text: 'secret-coverage-text' });
    expect(JSON.stringify(f.board.events())).not.toContain('secret-coverage-text');
    expect(JSON.stringify(f.board.quarantined())).not.toContain('secret-coverage-text');
  });

  describe('the coverage test can fail', () => {
    it('flags a new, unclassified method', () => {
      class WithExtra extends InvestigationBoard {
        dump(): string {
          return 'ungated';
        }
      }
      expect(unclassified(WithExtra.prototype)).toEqual(['dump']);
    });

    it('flags a write method that skips the gate', async () => {
      class Ungated extends InvestigationBoard {
        override async addHint(input: { by: Principal; text: string; about?: string }) {
          return { id: 'fake', kind: 'hint' as const, label: input.text };
        }
      }
      expect(await writeIsGated('addHint', Ungated)).toBe(false);
    });
  });
});
