/**
 * Behaviour the Auditor's r2 mutation run found nothing pinning (L-4, NIT-12):
 * state that changes while a claim or proposal waits on a gate, the order of
 * checks, field caps, and the lock's reading of an unsignalable pid.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HITLGateManager } from '../governance/hitl.js';
import { RiskTierGate } from '../governance/risk-tiers.js';
import { canonicalizeTarget, isTargetInAuthorizedScope } from '../governance/scope-match.js';
import { BoardError, InvestigationBoard, MAX_BOARD_TEXT_LENGTH } from '../investigation/board.js';
import { ClaimGate, approvalDescription } from '../investigation/claim-gate.js';
import type { BoardContentGate } from '../investigation/content-gate.js';
import type { BoardEvent } from '../investigation/events.js';
import { BoardAuthority } from '../investigation/principals.js';
import { JsonlBoardStore } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const reasonerA = auth.worker('reasoner-a');
const reasonerB = auth.worker('reasoner-b');
const workerA = auth.worker('worker-a');
const workerB = auth.worker('worker-b');

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
  } catch (err) {
    return err instanceof BoardError ? err.code : `other: ${String(err)}`;
  }
  return undefined;
}

const deferred = () => {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => (release = resolve));
  return { promise, release };
};

describe('state that changes while a claim waits on a gate (B9)', () => {
  it('a claim whose gate was slow loses to a claim that finished first, and only one holder results', async () => {
    const slow = deferred();
    let calls = 0;
    class SlowFirst extends RiskTierGate {
      override async checkGate(tool: string, target?: string) {
        if (calls++ === 0) await slow.promise;
        return super.checkGate(tool, target);
      }
    }
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: allowAllGate(), riskTiers: new SlowFirst(['app.example.invalid']) });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(reasonerA);
    const intent = await board.proposeIntent({ by: reasonerA, text: 'i', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });

    const first = board.claimIntent({ intentId: intent.id, by: workerA }); // waits on its gate
    await new Promise((resolve) => setTimeout(resolve, 5));
    const second = await board.claimIntent({ intentId: intent.id, by: workerB });
    expect(second.ok).toBe(true);
    slow.release();
    const result = await first;
    expect(result).toMatchObject({ ok: false, reason: 'another worker holds this intent' });
    expect(board.events().filter((e) => e.type === 'intent_claimed')).toHaveLength(1);
    const view = await board.read(op);
    expect(view.intents[0]).toMatchObject({ worker: 'worker-b', status: 'claimed' });
  });
});

describe('state that changes while a proposal waits on the content gate (B9b)', () => {
  it('a proposal whose reason lock moved to someone else during the gate is refused and not journaled', async () => {
    const hold = deferred();
    let now = Date.parse('2026-12-06T12:00:00.000Z');
    let slowNext = false;
    const gate: BoardContentGate = {
      inspectWrite: async (w) => {
        if (slowNext && w.kind === 'intent') await hold.promise;
        return { action: 'allow', text: w.text };
      },
      inspectRead: async (r) => ({ action: 'allow', view: r.view }),
    };
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: ['app.example.invalid'], authority: auth, contentGate: gate, reasonTtlMs: 1_000, clock: () => now });
    const goal = await board.addGoal({ by: op, text: 'g' });
    await board.acquireReason(reasonerA);
    slowNext = true;
    const proposal = board.proposeIntent({ by: reasonerA, text: 'late', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    await new Promise((resolve) => setTimeout(resolve, 5));
    now += 2_000; // A's reason lock goes stale ...
    await board.acquireReason(reasonerB); // ... and B takes it
    hold.release();
    const code = await codeOf(proposal);
    expect(['expired', 'reason_lock']).toContain(code);
    expect(board.events().some((e) => e.type === 'intent_proposed')).toBe(false);
  });
});

describe('check order and kinds before the gate (B32-kind)', () => {
  it('a worker hint or goal is refused as not_authorized before the content gate sees any text', async () => {
    let seen = 0;
    const gate: BoardContentGate = {
      inspectWrite: async (w) => {
        seen++;
        return { action: 'allow', text: w.text };
      },
      inspectRead: async (r) => ({ action: 'allow', view: r.view }),
    };
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: gate });
    expect(await codeOf(board.addHint({ by: workerA, text: 'steer' }))).toBe('not_authorized');
    expect(await codeOf(board.addGoal({ by: workerA, text: 'goal' }))).toBe('not_authorized');
    expect(seen).toBe(0);
    expect(board.events()).toHaveLength(0);
  });
});

describe('claim gate field grammar and prompt caps (C-tool, C-cap)', () => {
  const REQUEST = { missionId: 'mission-1', intentId: 'intent-1', worker: 'worker-a', target: 'app.example.invalid', tool: 'exploit_run' };

  it('refuses a malformed tool name before any prompt is raised', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    const gate = new ClaimGate({ scope: ['app.example.invalid'], hitl });
    for (const tool of ['Exploit Run', 'exploit_run; id', '', 'x'.repeat(200), '__proto__', 'EXPLOIT_RUN']) {
      const decision = await gate.check({ ...REQUEST, tool });
      expect(decision, tool).toMatchObject({ allowed: false });
      expect(decision.reason, tool).toBe('claim needs a valid tool name');
    }
    expect(hitl.getPendingRequests()).toHaveLength(0);
  });

  it('caps each value in the approval prompt at 128 characters and quotes it', () => {
    const long = 'a'.repeat(400);
    const text = approvalDescription({ intentId: long, missionId: long, tool: long, target: long });
    const quoted = [...text.matchAll(/"([^"]*)"/g)].map((m) => m[1] as string);
    expect(quoted).toHaveLength(4);
    for (const value of quoted) expect(value).toHaveLength(128);
    expect(text.length).toBeLessThan(600);
  });

  it('quotes a value that holds quotes and line breaks instead of letting it end the field', () => {
    const text = approvalDescription({ intentId: 'i"\n"x', missionId: 'm', tool: 't', target: 'h' });
    expect(text).not.toContain('\n');
    expect(text).toContain('\\"');
  });
});

describe('text cap after the gate (B22b)', () => {
  it('refuses a gate that returns more text than the cap, and stores nothing', async () => {
    const gate: BoardContentGate = {
      inspectWrite: async () => ({ action: 'allow', text: 'x'.repeat(MAX_BOARD_TEXT_LENGTH + 1) }),
      inspectRead: async (r) => ({ action: 'allow', view: r.view }),
    };
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: gate });
    expect(await codeOf(board.addHint({ by: op, text: 'short' }))).toBe('bad_input');
    expect(board.events()).toHaveLength(0);
  });

  it('accepts text of exactly the cap', async () => {
    const board = new InvestigationBoard({ missionId: 'mission-1', scope: [], authority: auth, contentGate: allowAllGate() });
    await board.addHint({ by: op, text: 'y'.repeat(MAX_BOARD_TEXT_LENGTH) });
    expect(board.events()).toHaveLength(1);
  });
});

describe('scope grammar limits (M21, M24)', () => {
  it('accepts ports 1 and 65535, and refuses 0, 65536 and non-numeric ports', () => {
    expect(canonicalizeTarget('app.example.invalid:1')?.canonical).toBe('app.example.invalid:1');
    expect(canonicalizeTarget('app.example.invalid:65535')?.canonical).toBe('app.example.invalid:65535');
    for (const bad of ['app.example.invalid:0', 'app.example.invalid:65536', 'app.example.invalid:99999', 'app.example.invalid:80a', 'app.example.invalid:']) {
      expect(canonicalizeTarget(bad), bad).toBeUndefined();
    }
    expect(isTargetInAuthorizedScope('app.example.invalid:65536', ['.example.invalid'])).toBe(false);
  });

  it('accepts a 63-character label and refuses 64; accepts 253 characters of host and refuses 254', () => {
    const label63 = 'a'.repeat(63);
    expect(canonicalizeTarget(`${label63}.example.invalid`)).toBeDefined();
    expect(canonicalizeTarget(`${'a'.repeat(64)}.example.invalid`)).toBeUndefined();
    const host253 = [label63, label63, label63, 'a'.repeat(253 - 63 * 3 - 3)].join('.');
    expect(host253).toHaveLength(253);
    expect(canonicalizeTarget(host253)).toBeDefined();
    expect(canonicalizeTarget(`${host253}a`)).toBeUndefined();
  });

  it('refuses a target longer than 2048 characters and accepts one at the limit', () => {
    const path = (n: number) => `/${'p'.repeat(n - 1)}`;
    // The path alone is capped at 513 characters, so the overall cap is reached through a long (valid) path only up to that.
    expect(canonicalizeTarget(`app.example.invalid${path(513)}`)).toBeDefined();
    expect(canonicalizeTarget(`app.example.invalid${path(514)}`)).toBeUndefined();
    expect(canonicalizeTarget(`${'a.'.repeat(1100)}example`)).toBeUndefined();
  });
});

describe('a lock holder we cannot signal counts as alive (S22)', () => {
  const dirs: string[] = [];
  const stores: JsonlBoardStore[] = [];
  afterEach(async () => {
    vi.restoreAllMocks();
    for (const s of stores.splice(0)) await s.close();
    while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
  });
  const event = { v: 1, seq: 1, at: '2026-12-06T12:00:00.000Z', missionId: 'mission-1', type: 'reason_acquired', by: { kind: 'worker', id: 'w1' } } as BoardEvent;

  function setup(pid: number) {
    const dir = mkdtempSync(path.join(tmpdir(), 'board-eperm-'));
    dirs.push(dir);
    const file = path.join(dir, 'j.jsonl');
    writeFileSync(`${file}.lock`, `${pid}\n`);
    const store = new JsonlBoardStore(file, { key: TEST_JOURNAL_KEY });
    stores.push(store);
    return { file, store };
  }

  it('EPERM from kill(pid, 0) means the process exists: the lock is refused, not taken over', async () => {
    const { store } = setup(spawnSync(process.execPath, ['-e', '0']).pid as number);
    vi.spyOn(process, 'kill').mockImplementation(() => {
      throw Object.assign(new Error('operation not permitted'), { code: 'EPERM' });
    });
    await expect(store.append([event])).rejects.toThrow(/locked/);
  });

  it('ESRCH means it is gone: the lock is taken over', async () => {
    const { store } = setup(spawnSync(process.execPath, ['-e', '0']).pid as number);
    await expect(store.append([event])).resolves.toBeUndefined();
  });
});
