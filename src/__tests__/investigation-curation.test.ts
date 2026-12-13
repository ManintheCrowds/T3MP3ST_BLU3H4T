import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { BoardError, InvestigationBoard, type BoardOptions } from '../investigation/board.js';
import type { BoardEvent } from '../investigation/events.js';
import { BoardAuthority } from '../investigation/principals.js';
import { sealJournalLine } from '../investigation/store.js';
import { allowAllGate } from './helpers/board-gates.js';
import { TEST_JOURNAL_KEY, restartStore } from './helpers/journal.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const reasoner = auth.worker('reasoner');
const owner = auth.worker('owner');
const other = auth.worker('other');
const AT = '2026-12-06T12:00:00.000Z';

const options = (extra: Partial<BoardOptions> = {}): BoardOptions => ({
  missionId: 'mission-1',
  scope: ['app.example.invalid'],
  authority: auth,
  assetIds: ['asset-1'],
  contentGate: allowAllGate(),
  ...extra,
});

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
  } catch (err) {
    return err instanceof BoardError ? err.code : `other: ${String(err)}`;
  }
  return undefined;
}

async function seeded(board: InvestigationBoard) {
  const goal = await board.addGoal({ by: op, text: 'find the cause' });
  await board.acquireReason(reasoner);
  const a = await board.proposeIntent({ by: reasoner, text: 'intent a', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  const b = await board.proposeIntent({ by: reasoner, text: 'intent b', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
  await board.releaseReason(reasoner);
  const hint = await board.addHint({ by: op, text: 'a note' });
  return { goal, a, b, hint };
}

describe('linkFinding and anchor: a human or the last holder (Auditor L-2, TW N-4)', () => {
  it('a worker that never claimed the intent cannot link a finding to it', async () => {
    const board = new InvestigationBoard(options());
    const { a } = await seeded(board);
    expect(await codeOf(board.linkFinding({ intentId: a.id, by: other, findingRef: 'finding-1' }))).toBe('not_held');
    expect(board.events().some((e) => e.type === 'finding_linked')).toBe(false);
  });

  it('a worker that claimed a different intent cannot link to this one', async () => {
    const board = new InvestigationBoard(options());
    const { a, b } = await seeded(board);
    await board.claimIntent({ intentId: b.id, by: owner });
    expect(await codeOf(board.linkFinding({ intentId: a.id, by: owner, findingRef: 'finding-1' }))).toBe('not_held');
  });

  it('the last holder may link while holding, after release and after concluding', async () => {
    const board = new InvestigationBoard(options());
    const { a } = await seeded(board);
    await board.claimIntent({ intentId: a.id, by: owner });
    await board.linkFinding({ intentId: a.id, by: owner, findingRef: 'finding-1' });
    await board.releaseIntent(a.id, owner);
    await board.linkFinding({ intentId: a.id, by: owner, findingRef: 'finding-2' });
    await board.claimIntent({ intentId: a.id, by: owner });
    await board.concludeIntent(a.id, owner);
    await board.linkFinding({ intentId: a.id, by: owner, findingRef: 'finding-3' });
    expect(await codeOf(board.linkFinding({ intentId: a.id, by: other, findingRef: 'finding-4' }))).toBe('not_held');
  });

  it('after another worker takes the intent over, the first holder loses the right', async () => {
    const board = new InvestigationBoard(options());
    const { a } = await seeded(board);
    await board.claimIntent({ intentId: a.id, by: owner });
    await board.releaseIntent(a.id, owner);
    await board.claimIntent({ intentId: a.id, by: other });
    expect(await codeOf(board.linkFinding({ intentId: a.id, by: owner, findingRef: 'finding-1' }))).toBe('not_held');
    await board.linkFinding({ intentId: a.id, by: other, findingRef: 'finding-2' });
  });

  it('a human may link and anchor on any intent', async () => {
    const board = new InvestigationBoard(options());
    const { a } = await seeded(board);
    const finding = await board.linkFinding({ intentId: a.id, by: op, findingRef: 'finding-1' });
    expect(finding.origin).toBe('operator_human');
    await board.anchor({ nodeId: finding.id, assetId: 'asset-1', by: op });
    await board.anchor({ nodeId: a.id, assetId: 'asset-1', by: op });
  });

  it('a worker may anchor nodes of its own intent, and no others', async () => {
    const board = new InvestigationBoard(options());
    const { a, b, goal, hint } = await seeded(board);
    await board.claimIntent({ intentId: a.id, by: owner });
    const fact = await board.recordFact({ intentId: a.id, by: owner, text: 'resolves to 192.0.2.10' });
    const finding = await board.linkFinding({ intentId: a.id, by: owner, findingRef: 'finding-1' });
    await board.anchor({ nodeId: a.id, assetId: 'asset-1', by: owner }); // its intent
    await board.anchor({ nodeId: fact.id, assetId: 'asset-1', by: owner });
    await board.anchor({ nodeId: finding.id, assetId: 'asset-1', by: owner });
    expect(await codeOf(board.anchor({ nodeId: a.id, assetId: 'asset-1', by: other }))).toBe('not_held');
    expect(await codeOf(board.anchor({ nodeId: fact.id, assetId: 'asset-1', by: other }))).toBe('not_held');
    expect(await codeOf(board.anchor({ nodeId: b.id, assetId: 'asset-1', by: owner }))).toBe('not_held');
    expect(await codeOf(board.anchor({ nodeId: goal.id, assetId: 'asset-1', by: owner }))).toBe('not_held');
    expect(await codeOf(board.anchor({ nodeId: hint.id, assetId: 'asset-1', by: owner }))).toBe('not_held');
  });

  it('anchor reports coded errors, and a refused anchor does not consume a sequence number', async () => {
    const board = new InvestigationBoard(options());
    const { a } = await seeded(board);
    expect(await codeOf(board.anchor({ nodeId: 'no-such-node', assetId: 'asset-1', by: op }))).toBe('not_found');
    expect(await codeOf(board.anchor({ nodeId: a.id, assetId: 'asset-unknown', by: op }))).toBe('illegal');
    const before = board.events().length;
    await board.anchor({ nodeId: a.id, assetId: 'asset-1', by: op });
    expect(board.events().map((e) => e.seq)).toEqual(Array.from({ length: before + 1 }, (_, i) => i + 1));
  });
});

describe('replay checks finding_linked and anchor_added', () => {
  const dirs: string[] = [];
  afterEach(() => {
    while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
  });

  /** A real journal, extended with sealed (key-holder-forged) lines. */
  async function withForged(build: (ids: { intent: string; fact: string }) => BoardEvent[]) {
    const dir = mkdtempSync(path.join(tmpdir(), 'board-curate-'));
    dirs.push(dir);
    const file = path.join(dir, 'j.jsonl');
    const board = await InvestigationBoard.open(options(), await restartStore(file));
    const { a } = await seeded(board);
    await board.claimIntent({ intentId: a.id, by: owner });
    const fact = await board.recordFact({ intentId: a.id, by: owner, text: 'resolves to 192.0.2.10' });
    await board.close();
    const lines = readFileSync(file, 'utf8').trimEnd().split('\n');
    const last = JSON.parse(lines[lines.length - 1] as string) as { mac: string; e: BoardEvent };
    let prev = last.mac;
    let seq = last.e.seq;
    const extra = build({ intent: a.id, fact: fact.id }).map((event) => {
      const sealed = sealJournalLine(TEST_JOURNAL_KEY, prev, { ...event, seq: ++seq } as BoardEvent);
      prev = sealed.mac;
      return sealed.line;
    });
    writeFileSync(file, `${[...lines, ...extra].join('\n')}\n`);
    rmSync(`${file}.head`); // the forged lines extend the chain legitimately; no stale head to trip over
    return InvestigationBoard.open(options(), await restartStore(file));
  }

  const event = (body: Record<string, unknown>) => ({ v: 1, seq: 0, at: AT, missionId: 'mission-1', ...body }) as unknown as BoardEvent;

  it('quarantines a finding linked by a worker that never held the intent', async () => {
    const board = await withForged(({ intent }) => [event({ type: 'finding_linked', nodeId: 'forged-finding', intentId: intent, by: { kind: 'worker', id: 'other' }, findingRef: 'finding-9' })]);
    expect(board.quarantined()).toContainEqual(expect.objectContaining({ type: 'finding_linked', reason: 'not_held' }));
    expect((await board.read(op)).nodes.some((n) => n.ref === 'finding-9')).toBe(false);
  });

  it('replays a finding linked by the last holder or by a human', async () => {
    const board = await withForged(({ intent }) => [
      event({ type: 'finding_linked', nodeId: 'f-holder', intentId: intent, by: { kind: 'worker', id: 'owner' }, findingRef: 'finding-1' }),
      event({ type: 'finding_linked', nodeId: 'f-human', intentId: intent, by: { kind: 'human', id: 'operator-a' }, findingRef: 'finding-2' }),
    ]);
    expect(board.quarantined()).toEqual([]);
    expect((await board.read(op)).nodes.filter((n) => n.kind === 'finding')).toHaveLength(2);
  });

  it('quarantines an anchor by a worker that does not own the node\'s intent', async () => {
    const board = await withForged(({ fact }) => [event({ type: 'anchor_added', nodeId: fact, assetId: 'asset-1', by: { kind: 'worker', id: 'other' } })]);
    expect(board.quarantined()).toContainEqual(expect.objectContaining({ type: 'anchor_added', reason: 'not_authorized' }));
    expect((await board.read(op)).anchors).toEqual([]);
  });

  it('replays an anchor by the last holder', async () => {
    const board = await withForged(({ fact }) => [event({ type: 'anchor_added', nodeId: fact, assetId: 'asset-1', by: { kind: 'worker', id: 'owner' } })]);
    expect(board.quarantined()).toEqual([]);
    expect((await board.read(op)).anchors).toHaveLength(1);
  });
});
