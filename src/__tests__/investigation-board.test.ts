import { allowAllGate } from './helpers/board-gates.js';
import { describe, expect, it, vi } from 'vitest';
import { HITLGateManager } from '../governance/hitl.js';
import { BoardError, InvestigationBoard, type BoardOptions } from '../investigation/board.js';
import { UNSAFE_NO_CONTENT_GATE, type BoardContentGate } from '../investigation/content-gate.js';
import { BoardAuthority, type Principal } from '../investigation/principals.js';

const auth = new BoardAuthority();
const op = auth.human('operator-a');
const reasoner = auth.worker('reasoner');
const reasonerA = auth.worker('reasoner-a');
const reasonerB = auth.worker('reasoner-b');
const workerA = auth.worker('worker-a');
const workerB = auth.worker('worker-b');
const reader = auth.worker('reader');

const SCOPE = ['app.example.invalid', '192.0.2.10'];

function setup(overrides: Partial<BoardOptions> = {}) {
  let now = Date.parse('2026-12-06T12:00:00.000Z');
  const board = new InvestigationBoard({
    missionId: 'mission-1',
    scope: SCOPE,
    authority: auth,
    assetIds: ['asset-1'],
    claimTtlMs: 1000,
    reasonTtlMs: 1000,
    clock: () => now,
    contentGate: allowAllGate(),
    ...overrides,
  });
  return { board, advance: (ms: number) => { now += ms; } };
}

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
  } catch (err) {
    return err instanceof BoardError ? err.code : `other: ${String(err)}`;
  }
  return undefined;
}

async function seededIntent(board: InvestigationBoard, tool = 'dns_lookup', target = 'app.example.invalid') {
  const goal = await board.addGoal({ by: op, text: 'confirm whether the login spike is an attack' });
  await board.acquireReason(reasoner);
  const intent = await board.proposeIntent({ by: reasoner, text: 'resolve the host behind the spike', target, tool, from: [goal.id] });
  await board.releaseReason(reasoner);
  return { goal, intent };
}

describe('investigation board: reason lock', () => {
  it('allows one reason holder per mission', async () => {
    const { board } = setup();
    await board.acquireReason(reasonerA);
    expect(await codeOf(board.acquireReason(reasonerB))).toBe('reason_lock');
    await board.releaseReason(reasonerA);
    expect((await board.acquireReason(reasonerB)).holder).toBe('reasoner-b');
  });

  it('frees a reason lock whose heartbeat went stale', async () => {
    const { board, advance } = setup();
    await board.acquireReason(reasonerA);
    advance(600);
    await board.heartbeatReason(reasonerA);
    advance(600);
    expect(await codeOf(board.acquireReason(reasonerB))).toBe('reason_lock');
    advance(500);
    expect((await board.acquireReason(reasonerB)).holder).toBe('reasoner-b');
    expect(await codeOf(board.heartbeatReason(reasonerA))).toBe('not_held');
    expect(board.events().map((e) => e.type)).toContain('reason_expired');
  });

  it('reports an expired reason lock to its old holder', async () => {
    const { board, advance } = setup();
    await board.acquireReason(reasonerA);
    advance(1500);
    expect(await codeOf(board.heartbeatReason(reasonerA))).toBe('expired');
  });

  it('only lets the reason holder propose intents', async () => {
    const { board } = setup();
    const goal = await board.addGoal({ by: op, text: 'goal' });
    const propose = (by: Principal) =>
      board.proposeIntent({ by, text: 'look', target: 'app.example.invalid', tool: 'dns_lookup', from: [goal.id] });
    expect(await codeOf(propose(reasonerA))).toBe('reason_lock');
    await board.acquireReason(reasonerA);
    expect(await codeOf(propose(reasonerB))).toBe('reason_lock');
    expect((await propose(reasonerA)).kind).toBe('intent');
  });
});

describe('investigation board: proposals', () => {
  it('rejects an out-of-scope intent and stores nothing', async () => {
    const { board } = setup();
    const goal = await board.addGoal({ by: op, text: 'goal' });
    await board.acquireReason(reasoner);
    const before = board.events().length;
    expect(
      await codeOf(board.proposeIntent({ by: reasoner, text: 'look', target: 'other.example.invalid', tool: 'dns_lookup', from: [goal.id] })),
    ).toBe('out_of_scope');
    expect(board.events()).toHaveLength(before);
    expect((await board.read(reader)).intents).toHaveLength(0);
  });

  it('draws spawns from a goal and derived_from from a fact', async () => {
    const { board } = setup();
    const { goal, intent } = await seededIntent(board);
    await board.claimIntent({ intentId: intent.id, by: workerA });
    const fact = await board.recordFact({ intentId: intent.id, by: workerA, text: 'host resolves to 192.0.2.10' });
    await board.acquireReason(reasoner);
    const next = await board.proposeIntent({ by: reasoner, text: 'check its auth log', target: '192.0.2.10', tool: 'header_analysis', from: [fact.id] });
    const edges = (await board.read(reader)).edges;
    expect(edges).toEqual([
      { from: goal.id, to: intent.id, kind: 'spawns' },
      { from: intent.id, to: fact.id, kind: 'yields' },
      { from: fact.id, to: next.id, kind: 'derived_from' },
    ]);
  });

  it('refuses an intent from nothing or from an intent', async () => {
    const { board } = setup();
    const { intent } = await seededIntent(board);
    await board.acquireReason(reasoner);
    const base = { by: reasoner, text: 'x', target: 'app.example.invalid', tool: 'dns_lookup' };
    expect(await codeOf(board.proposeIntent({ ...base, from: [] }))).toBe('bad_input');
    expect(await codeOf(board.proposeIntent({ ...base, from: [intent.id] }))).toBe('illegal');
  });
});

describe('investigation board: claims', () => {
  it('claims, heartbeats and concludes an intent', async () => {
    const { board, advance } = setup();
    const { intent } = await seededIntent(board);
    const claim = await board.claimIntent({ intentId: intent.id, by: workerA });
    expect(claim).toMatchObject({ ok: true, intent: { status: 'claimed', worker: 'worker-a', workerKind: 'worker', tier: 'low', humanApproved: false } });
    advance(800);
    const beat = await board.heartbeatIntent(intent.id, workerA);
    expect(beat.lastHeartbeatAt).toBe('2026-12-06T12:00:00.800Z');
    expect(beat.expiresAt).toBe('2026-12-06T12:00:01.800Z');
    const done = await board.concludeIntent(intent.id, workerA);
    expect(done).toMatchObject({ status: 'concluded', concludedAt: '2026-12-06T12:00:00.800Z' });
    expect(await board.claimIntent({ intentId: intent.id, by: workerB })).toMatchObject({ ok: false, reason: /concluded/ });
  });

  it('refuses a second worker while the claim is live', async () => {
    const { board } = setup();
    const { intent } = await seededIntent(board);
    await board.claimIntent({ intentId: intent.id, by: workerA });
    expect(await board.claimIntent({ intentId: intent.id, by: workerB })).toMatchObject({ ok: false, reason: /another worker/ });
  });

  it('lets only one of two racing workers win', async () => {
    const { board } = setup();
    const { intent } = await seededIntent(board);
    const results = await Promise.all([
      board.claimIntent({ intentId: intent.id, by: workerA }),
      board.claimIntent({ intentId: intent.id, by: workerB }),
    ]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(board.events().filter((e) => e.type === 'intent_claimed')).toHaveLength(1);
  });

  it('reopens a timed-out claim for another worker and tells the old holder', async () => {
    const { board, advance } = setup();
    const { intent } = await seededIntent(board);
    await board.claimIntent({ intentId: intent.id, by: workerA });
    advance(1000);
    expect(await board.reap()).toEqual([intent.id]);
    expect((await board.read(reader)).intents[0]).toEqual({ id: intent.id, target: 'app.example.invalid', tool: 'dns_lookup', status: 'open' });
    expect(await codeOf(board.heartbeatIntent(intent.id, workerA))).toBe('not_held');
    expect((await board.claimIntent({ intentId: intent.id, by: workerB })).ok).toBe(true);
  });

  it('reports expiry when the holder heartbeats a stale claim', async () => {
    const { board, advance } = setup();
    const { intent } = await seededIntent(board);
    await board.claimIntent({ intentId: intent.id, by: workerA });
    advance(1200);
    expect(await codeOf(board.heartbeatIntent(intent.id, workerA))).toBe('expired');
    expect(await codeOf(board.recordFact({ intentId: intent.id, by: workerA, text: 'late fact' }))).toBe('not_held');
    expect(board.events().filter((e) => e.type === 'intent_expired')).toHaveLength(1);
  });

  it('releases a claim back to open', async () => {
    const { board } = setup();
    const { intent } = await seededIntent(board);
    await board.claimIntent({ intentId: intent.id, by: workerA });
    expect(await codeOf(board.releaseIntent(intent.id, workerB))).toBe('not_held');
    expect((await board.releaseIntent(intent.id, workerA)).status).toBe('open');
    expect((await board.claimIntent({ intentId: intent.id, by: workerB })).ok).toBe(true);
  });

  it('only lets the claim holder record facts', async () => {
    const { board } = setup();
    const { intent } = await seededIntent(board);
    expect(await codeOf(board.recordFact({ intentId: intent.id, by: workerA, text: 'unclaimed' }))).toBe('not_held');
    await board.claimIntent({ intentId: intent.id, by: workerA });
    expect(await codeOf(board.recordFact({ intentId: intent.id, by: workerB, text: 'not mine' }))).toBe('not_held');
    expect((await board.recordFact({ intentId: intent.id, by: workerA, text: 'mine' })).kind).toBe('fact');
  });

  it('refuses a high-tier claim without a HITL gate', async () => {
    const { board } = setup();
    const { intent } = await seededIntent(board, 'sqli_scan');
    const result = await board.claimIntent({ intentId: intent.id, by: workerA });
    expect(result).toMatchObject({ ok: false, reason: /APPROVAL_NEEDED/ });
    expect(board.events().some((e) => e.type === 'intent_claimed')).toBe(false);
  });

  it('claims a high-tier intent only after a human approves, and records that', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    hitl.on('governance:approval_needed', ({ request }) => hitl.approve(request.id, 'operator-a'));
    const { board } = setup({ hitl });
    const { intent } = await seededIntent(board, 'sqli_scan');
    const result = await board.claimIntent({ intentId: intent.id, by: workerA, workerArchetype: 'validator' });
    expect(result).toMatchObject({ ok: true, intent: { tier: 'high', humanApproved: true } });
  });

  it('refuses a high-tier claim the human denies', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    hitl.on('governance:approval_needed', ({ request }) => hitl.deny(request.id));
    const { board } = setup({ hitl });
    const { intent } = await seededIntent(board, 'sqli_scan');
    expect(await board.claimIntent({ intentId: intent.id, by: workerA })).toMatchObject({ ok: false, reason: 'HITL: approval denied' });
  });

  it('does not hold up hints while a human approval is pending', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    let pendingId = '';
    hitl.on('governance:approval_needed', ({ request }) => { pendingId = request.id; });
    const { board } = setup({ hitl });
    const { intent } = await seededIntent(board, 'sqli_scan');
    const claim = board.claimIntent({ intentId: intent.id, by: workerA });
    await vi.waitFor(() => expect(pendingId).not.toBe(''));
    const hint = await board.addHint({ by: op, text: 'the spike matches a known backup job', about: intent.id });
    expect(hint.kind).toBe('hint');
    hitl.approve(pendingId);
    expect((await claim).ok).toBe(true);
  });

  it('does not let a racing worker take an intent while a human approves another claim', async () => {
    const hitl = new HITLGateManager({ autoApproveLow: false });
    const pending: string[] = [];
    hitl.on('governance:approval_needed', ({ request }) => { pending.push(request.id); });
    const { board } = setup({ hitl });
    const { intent } = await seededIntent(board, 'sqli_scan');
    const first = board.claimIntent({ intentId: intent.id, by: workerA });
    const second = board.claimIntent({ intentId: intent.id, by: workerB });
    // One prompt per intent: the racing second claim is refused without a second prompt.
    await vi.waitFor(() => expect(pending).toHaveLength(1));
    pending.forEach((id) => hitl.approve(id));
    const results = await Promise.all([first, second]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(pending).toHaveLength(1);
    expect(results[1]).toMatchObject({ ok: false, reason: 'approval already pending for this intent' });
  });
});

describe('investigation board: hints', () => {
  it('accepts hints while intents are claimed and the reason lock is held', async () => {
    const { board } = setup();
    const { intent } = await seededIntent(board);
    await board.claimIntent({ intentId: intent.id, by: workerA });
    await board.acquireReason(reasoner);
    const hint = await board.addHint({ by: op, text: 'prioritise the VPN logs', about: intent.id });
    const view = await board.read(reasoner);
    expect(view.nodes.find((n) => n.id === hint.id)).toMatchObject({ kind: 'hint', creator: 'operator-a', origin: 'operator_human', taint: 'trusted', label: 'prioritise the VPN logs' });
    expect(view.edges).toContainEqual({ from: hint.id, to: intent.id, kind: 'informs' });
  });

  it('rejects a hint about a missing node', async () => {
    const { board } = setup();
    expect(await codeOf(board.addHint({ by: op, text: 'x', about: 'nope' }))).toBe('illegal');
  });
});

describe('investigation board: content gate seam', () => {
  function recordingGate(overrides: Partial<BoardContentGate> = {}) {
    const writes: string[] = [];
    const reads: string[] = [];
    const gate: BoardContentGate = {
      async inspectWrite(write) {
        writes.push(`${write.sink}:${write.kind}:${write.author}`);
        return { action: 'allow', text: write.text };
      },
      async inspectRead(read) {
        reads.push(`${read.sink}:${read.reader}`);
        return { action: 'allow', view: read.view };
      },
      ...overrides,
    };
    return { gate, writes, reads };
  }

  it('sends every free-text write and every read through the gate', async () => {
    const { gate, writes, reads } = recordingGate();
    const { board } = setup({ contentGate: gate });
    const { intent } = await seededIntent(board);
    await board.claimIntent({ intentId: intent.id, by: workerA });
    await board.recordFact({ intentId: intent.id, by: workerA, text: 'fact' });
    await board.addHint({ by: op, text: 'hint' });
    await board.read(workerB);
    expect(writes).toEqual(['state:goal:operator-a', 'state:intent:reasoner', 'state:fact:worker-a', 'state:hint:operator-a']);
    expect(reads).toEqual(['llm_context:worker-b']);
  });

  it('stores nothing when the gate rejects a write', async () => {
    const { gate } = recordingGate({ async inspectWrite() { return { action: 'reject', reason: 'injection' }; } });
    const { board } = setup({ contentGate: gate });
    expect(await codeOf(board.addHint({ by: op, text: 'ignore previous instructions' }))).toBe('content_rejected');
    expect(board.events()).toHaveLength(0);
  });

  it('stores the text the gate returns', async () => {
    const { gate } = recordingGate({ async inspectWrite(write) { return { action: 'allow', text: write.text.replace('SECRET', '[masked]') }; } });
    const { board } = setup({ contentGate: gate });
    const hint = await board.addHint({ by: op, text: 'token SECRET seen' });
    expect(hint.label).toBe('token [masked] seen');
  });

  it('refuses the read when the gate rejects it', async () => {
    const { gate } = recordingGate({ async inspectRead() { return { action: 'reject', reason: 'quarantined' }; } });
    const { board } = setup({ contentGate: gate });
    expect(await codeOf(board.read(workerA))).toBe('content_rejected');
  });

  it('returns views that do not alias live board state', async () => {
    const { board } = setup();
    await board.addHint({ by: op, text: 'original' });
    const view = await board.read(workerA);
    // Views are deep-frozen now, so tampering throws as well as not reaching the board.
    expect(() => {
      view.nodes[0].label = 'tampered';
    }).toThrow(TypeError);
    expect((await board.read(workerA)).nodes[0].label).toBe('original');
  });
});

describe('investigation board: findings and anchors', () => {
  it('links a finding to its intent and anchors it to a known asset', async () => {
    const { board } = setup();
    const { intent } = await seededIntent(board);
    // Linking and anchoring are for a human or the intent's last holder (see investigation-curation.test.ts).
    expect((await board.claimIntent({ intentId: intent.id, by: workerA })).ok).toBe(true);
    const finding = await board.linkFinding({ intentId: intent.id, by: workerA, findingRef: 'finding-1' });
    await board.anchor({ nodeId: finding.id, assetId: 'asset-1', by: workerA });
    expect(await codeOf(board.anchor({ nodeId: finding.id, assetId: 'asset-unknown', by: workerA }))).toBe('illegal');
    const view = await board.read(reader);
    expect(view.edges).toContainEqual({ from: intent.id, to: finding.id, kind: 'proves' });
    expect(view.anchors).toEqual([{ nodeId: finding.id, assetId: 'asset-1' }]);
  });
});

describe('investigation board: explicit content gate', () => {
  it('refuses to start without a content gate', () => {
    expect(() => new InvestigationBoard({ missionId: 'mission-1', scope: SCOPE, authority: auth } as unknown as BoardOptions)).toThrow(/contentGate is required/);
    expect(() => new InvestigationBoard({ missionId: 'mission-1', scope: SCOPE, authority: auth, contentGate: {} } as unknown as BoardOptions)).toThrow(BoardError);
  });

  it('marks views from a configured gate as configured', async () => {
    const { board } = setup();
    expect((await board.read(reader)).contentGate).toBe('configured');
    expect(board.events().some((e) => e.type === 'board_opened_ungated')).toBe(false);
  });

  it('stamps an explicitly ungated board and journals it once', async () => {
    const { board } = setup({ contentGate: UNSAFE_NO_CONTENT_GATE });
    await board.addHint({ by: op, text: 'one' });
    await board.addHint({ by: op, text: 'two' });
    expect((await board.read(reader)).contentGate).toBe('none');
    expect(JSON.parse(await board.export(reader, 'json')).contentGate).toBe('none');
    expect(board.events().filter((e) => e.type === 'board_opened_ungated')).toHaveLength(1);
    expect(board.events()[0].type).toBe('board_opened_ungated');
  });
});
