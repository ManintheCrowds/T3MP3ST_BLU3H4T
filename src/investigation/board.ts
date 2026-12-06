/**
 * Investigation Board: a governed, shared blackboard for one mission.
 *
 * Workers coordinate only through the board (stigmergy): they read what
 * others deposited, claim an open intent under a lease, heartbeat while
 * they work, and deposit facts. Humans steer at any time with hints.
 *
 * Controls that stay in force:
 *   - Intent targets must be in mission scope when proposed and again when
 *     claimed. Claims also pass the risk-tier gate and, for high tier, HITL.
 *   - Only one worker may hold the mission's reason lock, and only the
 *     holder may propose new intents.
 *   - Every free-text write and every read goes through one BoardContentGate.
 *
 * Mutations are serialized. Human approval and content-gate checks run
 * outside that critical section, so a pending approval never blocks hints.
 */

import { randomUUID } from 'node:crypto';
import type { HITLGateManager } from '../governance/hitl.js';
import type { RiskTierGate } from '../governance/risk-tiers.js';
import { ClaimGate, type ClaimDecision } from './claim-gate.js';
import {
  isUnsafeNoContentGate,
  type BoardContentGate,
  type BoardView,
  type IntentState,
  type ReasonLockState,
} from './content-gate.js';
import { BOARD_EVENT_VERSION, type BoardEvent, type BoardEventBody } from './events.js';
import { exportBoard, type BoardExportFormat } from './export.js';
import { InvestigationGraph, MAX_HINT_LENGTH } from './index.js';
import { LeaseError, LeaseTable, type Clock, type Lease } from './lease.js';
import type { BoardStore } from './store.js';
import type { InvestigationKind, InvestigationNode } from './types.js';

export const DEFAULT_CLAIM_TTL_MS = 5 * 60_000;
export const DEFAULT_REASON_TTL_MS = 5 * 60_000;
export const MAX_BOARD_TEXT_LENGTH = MAX_HINT_LENGTH;

export type BoardErrorCode =
  | 'bad_input'
  | 'not_found'
  | 'out_of_scope'
  | 'not_held'
  | 'expired'
  | 'reason_lock'
  | 'concluded'
  | 'content_rejected'
  | 'illegal'
  | 'store_failed'
  | 'replay_failed';

export class BoardError extends Error {
  constructor(
    readonly code: BoardErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'BoardError';
  }
}

export interface BoardOptions {
  missionId: string;
  /** Authorized scope patterns for this mission. Empty scope refuses every intent. */
  scope: readonly string[];
  /** Asset ids that nodes may be anchored to. */
  assetIds?: readonly string[];
  riskTiers?: RiskTierGate;
  hitl?: HITLGateManager;
  claimTtlMs?: number;
  reasonTtlMs?: number;
  clock?: Clock;
  /**
   * The one seam for board reads and writes. Required: pass an SCP-backed gate,
   * or UNSAFE_NO_CONTENT_GATE to opt out explicitly (tests only).
   */
  contentGate: BoardContentGate;
}

export interface ProposeIntentInput {
  /** Must hold the mission's reason lock. */
  author: string;
  text: string;
  target: string;
  tool: string;
  /** Goal ids (spawns) or fact ids (derived_from) this intent comes from. At least one. */
  from: readonly string[];
}

export interface ClaimInput {
  intentId: string;
  worker: string;
  workerArchetype?: string;
}

export type ClaimResult =
  | { ok: true; intent: IntentState; decision: ClaimDecision }
  | { ok: false; reason: string; decision?: ClaimDecision };

interface IntentRecord {
  id: string;
  target: string;
  tool: string;
  status: IntentState['status'];
  worker?: string;
  claimedAt?: string;
  concludedAt?: string;
  tier?: IntentState['tier'];
  humanApproved?: boolean;
}

function requireText(value: unknown, what: string): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new BoardError('bad_input', `${what} is required`);
  }
  return value.trim();
}

export class InvestigationBoard {
  readonly missionId: string;
  protected graph: InvestigationGraph;
  protected readonly intents = new Map<string, IntentRecord>();
  protected readonly claims: LeaseTable;
  protected readonly reasonLock: LeaseTable;
  protected readonly gate: ClaimGate;
  protected readonly content: BoardContentGate;
  protected readonly clock: Clock;
  protected readonly journal: BoardEvent[] = [];
  private seq = 0;
  private tail: Promise<void> = Promise.resolve();
  private store?: BoardStore;
  private unflushed: BoardEvent[] = [];
  private storeFailure?: Error;
  private readonly ungated: boolean;
  private ungatedJournaled = false;

  constructor(options: BoardOptions) {
    this.missionId = requireText(options.missionId, 'missionId');
    this.clock = options.clock ?? Date.now;
    this.graph = new InvestigationGraph(options.assetIds ?? []);
    this.claims = new LeaseTable({ ttlMs: options.claimTtlMs ?? DEFAULT_CLAIM_TTL_MS, clock: this.clock });
    this.reasonLock = new LeaseTable({ ttlMs: options.reasonTtlMs ?? DEFAULT_REASON_TTL_MS, clock: this.clock });
    this.gate = new ClaimGate({ scope: options.scope, riskTiers: options.riskTiers, hitl: options.hitl });
    const gate = options.contentGate;
    if (!gate || typeof gate.inspectWrite !== 'function' || typeof gate.inspectRead !== 'function') {
      throw new BoardError('bad_input', 'a contentGate is required (use UNSAFE_NO_CONTENT_GATE to opt out explicitly)');
    }
    this.content = gate;
    this.ungated = isUnsafeNoContentGate(gate);
  }

  /**
   * Opens a board backed by `store`, replaying its journal first.
   *
   * Claims and the reason lock are not carried across a restart: any intent
   * still claimed in the journal is reopened (journaled as
   * leases_dropped_on_open), because no worker can still be heartbeating
   * a lease from a previous process.
   */
  static async open(options: BoardOptions, store: BoardStore): Promise<InvestigationBoard> {
    const board = new InvestigationBoard(options);
    await board.replayFrom(store);
    return board;
  }

  protected async replayFrom(store: BoardStore): Promise<void> {
    if (this.store || this.journal.length > 0) throw new BoardError('replay_failed', 'board already has state');
    const events = await store.load();
    let last = 0;
    for (const event of events) {
      if (event.missionId !== this.missionId) {
        throw new BoardError('replay_failed', `journal event ${event.seq} belongs to another mission`);
      }
      if (event.seq <= last) throw new BoardError('replay_failed', `journal seq ${event.seq} is out of order`);
      try {
        this.apply(event);
      } catch (err) {
        throw new BoardError('replay_failed', `journal event ${event.seq} does not apply: ${(err as Error).message}`);
      }
      this.journal.push(structuredClone(event));
      last = event.seq;
    }
    this.store = store;
    const stillClaimed = [...this.intents.values()].filter((record) => record.status === 'claimed').map((record) => record.id);
    if (stillClaimed.length > 0) {
      await this.exclusive(() => {
        this.commit({ type: 'leases_dropped_on_open', intentIds: stillClaimed });
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Writes
  // ---------------------------------------------------------------------------

  async addGoal(input: { author: string; text: string }): Promise<InvestigationNode> {
    const author = requireText(input.author, 'author');
    const text = await this.screenWrite('goal', author, input.text);
    const event = await this.exclusive(() => this.commit({ type: 'goal_added', nodeId: randomUUID(), author, text }));
    return this.nodeFor(event);
  }

  async proposeIntent(input: ProposeIntentInput): Promise<InvestigationNode> {
    const author = requireText(input.author, 'author');
    const target = requireText(input.target, 'target');
    const tool = requireText(input.tool, 'tool');
    if (!Array.isArray(input.from) || input.from.length === 0) {
      throw new BoardError('bad_input', 'an intent needs at least one goal or fact to come from');
    }
    if (!this.gate.inScope(target)) {
      throw new BoardError('out_of_scope', `target "${target}" not in authorized scope`);
    }
    const text = await this.screenWrite('intent', author, input.text, { target, tool });
    const event = await this.exclusive(() => {
      this.requireReasonHolder(author);
      const from = input.from.map((nodeId) => {
        const node = this.graph.getNode(nodeId);
        if (node?.kind === 'goal') return { nodeId, edge: 'spawns' as const };
        if (node?.kind === 'fact') return { nodeId, edge: 'derived_from' as const };
        throw new BoardError('illegal', 'an intent can only come from a goal or a fact');
      });
      return this.commit({ type: 'intent_proposed', nodeId: randomUUID(), author, text, target, tool, from });
    });
    return this.nodeFor(event);
  }

  /**
   * Claims an open intent for `worker`. Scope, risk tier and (for high tier)
   * human approval are checked first; the claim is then re-validated under
   * the board lock so a racing worker cannot double-claim.
   */
  async claimIntent(input: ClaimInput): Promise<ClaimResult> {
    const worker = requireText(input.worker, 'worker');
    const before = await this.exclusive(() => {
      this.reapLocked();
      return this.claimable(input.intentId, worker);
    });
    if (typeof before === 'string') return { ok: false, reason: before };

    const decision = await this.gate.check({
      missionId: this.missionId,
      intentId: before.id,
      worker,
      workerArchetype: input.workerArchetype,
      target: before.target,
      tool: before.tool,
    });
    if (!decision.allowed) {
      return { ok: false, reason: decision.reason ?? 'claim refused', decision };
    }

    return this.exclusive(() => {
      this.reapLocked();
      const record = this.claimable(input.intentId, worker);
      if (typeof record === 'string') return { ok: false as const, reason: record, decision };
      if (!this.gate.inScope(record.target)) {
        return { ok: false as const, reason: `target "${record.target}" not in authorized scope`, decision };
      }
      this.claims.acquire(record.id, worker);
      this.commit({ type: 'intent_claimed', intentId: record.id, worker, tier: decision.tier, humanApproved: decision.humanApproved });
      return { ok: true as const, intent: this.intentState(record), decision };
    });
  }

  async heartbeatIntent(intentId: string, worker: string): Promise<IntentState> {
    return this.exclusive(() => {
      const record = this.requireIntent(intentId);
      this.requireLiveClaim(record, worker);
      this.leaseOp(() => this.claims.heartbeat(record.id, worker));
      return this.intentState(record);
    });
  }

  async releaseIntent(intentId: string, worker: string): Promise<IntentState> {
    return this.exclusive(() => {
      const record = this.requireIntent(intentId);
      this.reapLocked();
      this.leaseOp(() => this.claims.release(record.id, worker));
      this.commit({ type: 'intent_released', intentId: record.id, worker });
      return this.intentState(record);
    });
  }

  async concludeIntent(intentId: string, worker: string): Promise<IntentState> {
    return this.exclusive(() => {
      const record = this.requireIntent(intentId);
      this.requireLiveClaim(record, worker);
      this.claims.release(record.id, worker);
      this.commit({ type: 'intent_concluded', intentId: record.id, worker });
      return this.intentState(record);
    });
  }

  /** Deposits a fact yielded by an intent. Only the worker holding a live claim may do this. */
  async recordFact(input: { intentId: string; worker: string; text: string }): Promise<InvestigationNode> {
    const worker = requireText(input.worker, 'worker');
    const text = await this.screenWrite('fact', worker, input.text);
    const event = await this.exclusive(() => {
      const record = this.requireIntent(input.intentId);
      this.requireLiveClaim(record, worker);
      return this.commit({ type: 'fact_recorded', nodeId: randomUUID(), intentId: record.id, author: worker, text });
    });
    return this.nodeFor(event);
  }

  /** Links an evidence-vault finding id to the intent that proved it. Verification stays with the quote gate. */
  async linkFinding(input: { intentId: string; author: string; findingRef: string }): Promise<InvestigationNode> {
    const author = requireText(input.author, 'author');
    const findingRef = requireText(input.findingRef, 'findingRef');
    const event = await this.exclusive(() => {
      const record = this.requireIntent(input.intentId);
      return this.commit({ type: 'finding_linked', nodeId: randomUUID(), intentId: record.id, author, findingRef });
    });
    return this.nodeFor(event);
  }

  /** Human judgment, any time. Never waits on a claim, a lease or the reason lock. */
  async addHint(input: { creator: string; text: string; about?: string }): Promise<InvestigationNode> {
    const creator = requireText(input.creator, 'creator');
    const text = await this.screenWrite('hint', creator, input.text);
    const event = await this.exclusive(() => {
      if (input.about !== undefined) {
        const target = this.graph.getNode(input.about);
        if (!target || target.kind === 'hint') throw new BoardError('illegal', 'hint target rejected');
      }
      return this.commit({ type: 'hint_added', nodeId: randomUUID(), creator, text, about: input.about });
    });
    return this.nodeFor(event);
  }

  async anchor(input: { nodeId: string; assetId: string; author: string }): Promise<void> {
    const author = requireText(input.author, 'author');
    await this.exclusive(() => {
      this.commit({ type: 'anchor_added', nodeId: input.nodeId, assetId: input.assetId, author });
    });
  }

  // ---------------------------------------------------------------------------
  // Reason lock (one per mission)
  // ---------------------------------------------------------------------------

  async acquireReason(worker: string): Promise<ReasonLockState> {
    const holder = requireText(worker, 'worker');
    return this.exclusive(() => {
      this.reapLocked();
      const current = this.reasonLock.get(this.missionId);
      if (current && current.holder !== holder) {
        throw new BoardError('reason_lock', 'another worker holds the reason lock for this mission');
      }
      const lease = this.reasonLock.acquire(this.missionId, holder);
      if (!current) this.commit({ type: 'reason_acquired', worker: holder });
      return this.reasonState(lease);
    });
  }

  async heartbeatReason(worker: string): Promise<ReasonLockState> {
    return this.exclusive(() => {
      this.requireReasonHolder(worker, 'not_held');
      return this.reasonState(this.leaseOp(() => this.reasonLock.heartbeat(this.missionId, worker)));
    });
  }

  async releaseReason(worker: string): Promise<void> {
    await this.exclusive(() => {
      this.reapLocked();
      this.leaseOp(() => this.reasonLock.release(this.missionId, worker));
      this.commit({ type: 'reason_released', worker });
    });
  }

  /** Frees stale claims and a stale reason lock. Returns the intent ids reopened. */
  async reap(): Promise<string[]> {
    return this.exclusive(() => this.reapLocked());
  }

  // ---------------------------------------------------------------------------
  // Reads
  // ---------------------------------------------------------------------------

  /** The board as `reader` may see it, after the content gate. Use this for agent prompts. */
  async read(reader: string): Promise<BoardView> {
    const who = requireText(reader, 'reader');
    const view = await this.exclusive(() => {
      this.reapLocked();
      return this.snapshot();
    });
    const verdict = await this.content.inspectRead({ sink: 'llm_context', missionId: this.missionId, reader: who, view });
    if (verdict.action !== 'allow') {
      throw new BoardError('content_rejected', `board read refused: ${verdict.reason}`);
    }
    return verdict.view;
  }

  /** Exports the graph as `reader` may see it. Goes through read(), so the content gate applies. */
  async export(reader: string, format: BoardExportFormat = 'json'): Promise<string> {
    return exportBoard(await this.read(reader), format);
  }

  /** Copies of every journaled event, in order. */
  events(): BoardEvent[] {
    return this.journal.map((event) => structuredClone(event));
  }

  // ---------------------------------------------------------------------------
  // Internals
  // ---------------------------------------------------------------------------

  protected snapshot(): BoardView {
    const reason = this.reasonLock.get(this.missionId);
    return {
      missionId: this.missionId,
      generatedAt: new Date(this.clock()).toISOString(),
      contentGate: this.ungated ? 'none' : 'configured',
      nodes: this.graph.listNodes(),
      edges: this.graph.listEdges(),
      anchors: this.graph.listAnchors(),
      intents: [...this.intents.values()].map((record) => this.intentState(record)),
      reason: reason ? this.reasonState(reason) : undefined,
    };
  }

  private async screenWrite(kind: InvestigationKind, author: string, raw: unknown, fields?: Record<string, string>): Promise<string> {
    const text = requireText(raw, `${kind} text`);
    if (text.length > MAX_BOARD_TEXT_LENGTH) throw new BoardError('bad_input', `${kind} text too long`);
    const verdict = await this.content.inspectWrite({ sink: 'state', missionId: this.missionId, kind, author, text, fields });
    if (verdict.action !== 'allow') {
      throw new BoardError('content_rejected', `board write refused: ${verdict.reason}`);
    }
    const screened = requireText(verdict.text, `${kind} text`);
    if (screened.length > MAX_BOARD_TEXT_LENGTH) throw new BoardError('bad_input', `${kind} text too long`);
    return screened;
  }

  /**
   * Runs `fn` alone, then persists whatever it journaled, in order. If the
   * store fails, the board refuses all later writes: memory is ahead of
   * disk and continuing would make the journal lie.
   */
  private exclusive<T>(fn: () => T | Promise<T>): Promise<T> {
    const guarded = async (): Promise<T> => {
      if (this.storeFailure) {
        throw new BoardError('store_failed', `board journal failed earlier: ${this.storeFailure.message}`);
      }
      try {
        this.noteUngated();
        return await fn();
      } finally {
        await this.flush();
      }
    };
    const run = this.tail.then(guarded, guarded);
    this.tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**
   * Applies the event, then journals it. If apply throws, nothing is journaled
   * and the sequence number is not consumed.
   */
  protected commit(body: BoardEventBody): BoardEvent {
    const event = this.stamp(body);
    this.apply(event);
    this.journal.push(event);
    if (this.store) this.unflushed.push(event);
    return event;
  }

  /** Journals, once per board instance, that this board runs without a content gate. */
  private noteUngated(): void {
    if (this.ungated && !this.ungatedJournaled) {
      this.ungatedJournaled = true;
      this.commit({ type: 'board_opened_ungated' });
    }
  }

  private async flush(): Promise<void> {
    if (!this.store || this.unflushed.length === 0) return;
    const batch = this.unflushed;
    this.unflushed = [];
    try {
      await this.store.append(batch);
    } catch (err) {
      this.storeFailure = err instanceof Error ? err : new Error(String(err));
      throw new BoardError('store_failed', `board journal write failed: ${this.storeFailure.message}`);
    }
  }

  private stamp(body: BoardEventBody): BoardEvent {
    return { v: BOARD_EVENT_VERSION, seq: this.seq + 1, at: new Date(this.clock()).toISOString(), missionId: this.missionId, ...body } as BoardEvent;
  }

  /** Applies an event to graph and intent state. Lease tables are live-only and handled by callers. */
  protected apply(event: BoardEvent): void {
    this.seq = Math.max(this.seq, event.seq);
    switch (event.type) {
      case 'goal_added':
        this.graph.restoreNode({ id: event.nodeId, kind: 'goal', label: event.text, creator: event.author, createdAt: event.at });
        return;
      case 'intent_proposed': {
        this.graph.restoreNode({ id: event.nodeId, kind: 'intent', label: event.text, creator: event.author, createdAt: event.at });
        for (const source of event.from) this.graph.link(source.nodeId, event.nodeId, source.edge);
        this.intents.set(event.nodeId, { id: event.nodeId, target: event.target, tool: event.tool, status: 'open' });
        return;
      }
      case 'intent_claimed': {
        const record = this.requireIntent(event.intentId);
        Object.assign(record, { status: 'claimed', worker: event.worker, claimedAt: event.at, tier: event.tier, humanApproved: event.humanApproved });
        return;
      }
      case 'intent_released':
      case 'intent_expired': {
        const record = this.requireIntent(event.intentId);
        if (record.status === 'claimed') {
          record.status = 'open';
          delete record.worker;
          delete record.claimedAt;
          delete record.tier;
          delete record.humanApproved;
        }
        return;
      }
      case 'intent_concluded': {
        const record = this.requireIntent(event.intentId);
        record.status = 'concluded';
        record.concludedAt = event.at;
        return;
      }
      case 'fact_recorded':
        this.graph.restoreNode({ id: event.nodeId, kind: 'fact', label: event.text, creator: event.author, createdAt: event.at });
        this.graph.link(event.intentId, event.nodeId, 'yields');
        return;
      case 'finding_linked':
        this.graph.restoreNode({ id: event.nodeId, kind: 'finding', ref: event.findingRef, creator: event.author, createdAt: event.at });
        this.graph.link(event.intentId, event.nodeId, 'proves');
        return;
      case 'hint_added':
        this.graph.restoreNode({ id: event.nodeId, kind: 'hint', label: event.text, creator: event.creator, createdAt: event.at });
        if (event.about !== undefined) this.graph.link(event.nodeId, event.about, 'informs');
        return;
      case 'anchor_added':
        this.graph.anchor(event.nodeId, event.assetId);
        return;
      case 'leases_dropped_on_open':
        for (const id of event.intentIds) {
          const record = this.requireIntent(id);
          if (record.status === 'claimed') {
            record.status = 'open';
            delete record.worker;
            delete record.claimedAt;
            delete record.tier;
            delete record.humanApproved;
          }
        }
        return;
      case 'reason_acquired':
      case 'reason_released':
      case 'reason_expired':
      case 'board_opened_ungated':
        return;
      default: {
        const unknown: never = event;
        throw new BoardError('bad_input', `unknown board event ${(unknown as { type?: string }).type}`);
      }
    }
  }

  protected reapLocked(): string[] {
    const reopened: string[] = [];
    for (const lease of this.claims.reap()) {
      const record = this.intents.get(lease.key);
      if (record?.status === 'claimed' && record.worker === lease.holder) {
        this.commit({ type: 'intent_expired', intentId: lease.key, worker: lease.holder });
        reopened.push(lease.key);
      }
    }
    for (const lease of this.reasonLock.reap()) {
      this.commit({ type: 'reason_expired', worker: lease.holder });
    }
    return reopened;
  }

  private claimable(intentId: string, worker: string): IntentRecord | string {
    const record = this.intents.get(intentId);
    if (!record) return 'intent not found';
    if (record.status === 'concluded') return 'intent already concluded';
    const lease = this.claims.get(record.id);
    if (lease && lease.holder !== worker) return 'intent is claimed by another worker';
    if (lease) return 'intent is already claimed by this worker';
    return record;
  }

  private requireIntent(intentId: string): IntentRecord {
    const record = this.intents.get(intentId);
    if (!record) throw new BoardError('not_found', 'intent not found');
    return record;
  }

  /** Reaps first, so a claim whose heartbeat went stale is reported as expired and reopened. */
  private requireLiveClaim(record: IntentRecord, worker: string): void {
    if (record.status === 'concluded') throw new BoardError('concluded', 'intent already concluded');
    const reopened = this.reapLocked();
    if (reopened.includes(record.id) && !this.claims.get(record.id)) {
      throw new BoardError('expired', 'claim on this intent expired');
    }
    const lease = this.claims.get(record.id);
    if (!lease || lease.holder !== worker) {
      throw new BoardError('not_held', 'worker does not hold a live claim on this intent');
    }
  }

  private requireReasonHolder(worker: string, code: BoardErrorCode = 'reason_lock'): void {
    const stale = this.reasonLock.reap();
    for (const lease of stale) this.commit({ type: 'reason_expired', worker: lease.holder });
    if (stale.some((lease) => lease.holder === worker)) {
      throw new BoardError('expired', 'reason lock expired');
    }
    const lease = this.reasonLock.get(this.missionId);
    if (!lease || lease.holder !== worker) {
      throw new BoardError(code, 'worker does not hold the reason lock for this mission');
    }
  }

  private leaseOp<T>(fn: () => T): T {
    try {
      return fn();
    } catch (err) {
      if (err instanceof LeaseError) {
        throw new BoardError(err.code === 'expired' ? 'expired' : err.code === 'bad_input' ? 'bad_input' : 'not_held', err.message);
      }
      throw err;
    }
  }

  private nodeFor(event: BoardEvent): InvestigationNode {
    const node = 'nodeId' in event ? this.graph.getNode(event.nodeId) : undefined;
    if (!node) throw new BoardError('not_found', 'node missing after write');
    return node;
  }

  private intentState(record: IntentRecord): IntentState {
    const state: IntentState = { id: record.id, target: record.target, tool: record.tool, status: record.status };
    const lease = record.status === 'claimed' ? this.claims.get(record.id) : undefined;
    if (record.worker !== undefined) state.worker = record.worker;
    if (record.claimedAt !== undefined) state.claimedAt = record.claimedAt;
    if (lease) {
      state.lastHeartbeatAt = new Date(lease.lastHeartbeatAt).toISOString();
      state.expiresAt = new Date(lease.expiresAt).toISOString();
    }
    if (record.concludedAt !== undefined) state.concludedAt = record.concludedAt;
    if (record.tier !== undefined) state.tier = record.tier;
    if (record.humanApproved !== undefined) state.humanApproved = record.humanApproved;
    return state;
  }

  private reasonState(lease: Lease): ReasonLockState {
    return {
      holder: lease.holder,
      acquiredAt: new Date(lease.acquiredAt).toISOString(),
      lastHeartbeatAt: new Date(lease.lastHeartbeatAt).toISOString(),
      expiresAt: new Date(lease.expiresAt).toISOString(),
    };
  }
}
