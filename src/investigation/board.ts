/**
 * Investigation Board: a governed, shared blackboard for one mission.
 *
 * Workers coordinate only through the board (stigmergy): they read what
 * others deposited, claim an open intent under a lease, heartbeat while
 * they work, and deposit facts. Humans steer at any time with hints.
 *
 * Controls that stay in force:
 *   - Callers act through Principal handles minted by the board's
 *     BoardAuthority. Only human principals add goals and hints.
 *   - Every node carries an origin and a taint label set by the board.
 *   - Intent targets must be in mission scope when proposed and again when
 *     claimed. Claims also pass the risk-tier gate and, for high tier, HITL.
 *   - Only one principal may hold the mission's reason lock, and only the
 *     holder may propose new intents.
 *   - Every free-text write and every read goes through one BoardContentGate.
 *
 * Mutations are serialized. Human approval and content-gate checks run
 * outside that critical section, so a pending approval never blocks hints.
 */

import { createHash, randomUUID } from 'node:crypto';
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
import { BOARD_EVENT_VERSION, type BoardEvent, type BoardEventBody, type PrincipalRef } from './events.js';
import { exportBoard, type BoardExportFormat } from './export.js';
import { ContentGateFailure, DEFAULT_CONTENT_GATE_TIMEOUT_MS, callGate, checkReadVerdictShape, checkReadView, checkWriteVerdict, deepFreeze } from './gate-call.js';
import { ARCHETYPE_FIELD, FINDING_REF_FIELD, FieldError, ID_FIELD, TOOL_FIELD, canonicalIntentTarget, checkField } from './fields.js';
import { InvestigationGraph, MAX_HINT_LENGTH } from './index.js';
import { MAX_TIMER_MS, WriteRate, applyReadBudget, effectiveReserve, resolveLimits, resolveReadBudget, type BoardLimits, type ReadBudget } from './limits.js';
import { LeaseError, LeaseTable, monotonicClock, monotonicNow, type Clock, type Lease } from './lease.js';
import { BoardAuthority, principalKey, type Principal } from './principals.js';
import { BoardStoreError, MAX_JOURNAL_LINE_BYTES, validateBoardEvent, type BoardStore } from './store.js';
import type { InvestigationKind, InvestigationNode, NodeOrigin, NodeTaint } from './types.js';

export const DEFAULT_CLAIM_TTL_MS = 5 * 60_000;
export const DEFAULT_REASON_TTL_MS = 5 * 60_000;
export const MAX_BOARD_TEXT_LENGTH = MAX_HINT_LENGTH;
export const DEFAULT_CONTENT_GATE_MAX_ROUNDS = 3;
const VERDICT_CACHE_SIZE = 64;
const NODE_EVENTS: ReadonlySet<BoardEvent['type']> = new Set(['goal_added', 'intent_proposed', 'fact_recorded', 'finding_linked', 'hint_added']);

export type BoardErrorCode =
  | 'bad_input'
  | 'not_found'
  | 'not_authorized'
  | 'out_of_scope'
  | 'not_held'
  | 'expired'
  | 'reason_lock'
  | 'concluded'
  | 'content_rejected'
  | 'content_gate_failed'
  | 'illegal'
  | 'store_failed'
  | 'limit_reached'
  | 'replay_failed';

/**
 * Board errors carry a code and a fixed message. Messages never include
 * caller input, gate verdict reasons, target text or store error text.
 * Diagnostic detail, when there is any, sits in the non-enumerable
 * `detail` property so it does not reach logs or JSON by accident.
 */
export class BoardError extends Error {
  declare readonly detail?: unknown;

  constructor(
    readonly code: BoardErrorCode,
    message: string,
    detail?: unknown,
  ) {
    super(message);
    this.name = 'BoardError';
    if (detail !== undefined) Object.defineProperty(this, 'detail', { value: detail, enumerable: false, writable: false, configurable: false });
  }
}

export interface BoardOptions {
  missionId: string;
  /** Authorized scope patterns for this mission. Empty scope refuses every intent. */
  scope: readonly string[];
  /** Mints the principals this board accepts. Keep it with operator-facing code. */
  authority: BoardAuthority;
  /** Asset ids that nodes may be anchored to. */
  assetIds?: readonly string[];
  riskTiers?: RiskTierGate;
  hitl?: HITLGateManager;
  /** How long a high-tier claim waits for a human before it is refused. Default 15 minutes. */
  approvalTimeoutMs?: number;
  /** Most approval prompts waiting on a human at once, across intents. Default 5. */
  maxPendingApprovals?: number;
  claimTtlMs?: number;
  reasonTtlMs?: number;
  clock?: Clock;
  /**
   * The one seam for board reads and writes. Required: pass an SCP-backed gate,
   * or UNSAFE_NO_CONTENT_GATE to opt out explicitly (tests only).
   */
  contentGate: BoardContentGate;
  /** Deadline for each content-gate call, in ms. A gate that misses it fails closed. Default 2000. */
  contentGateTimeoutMs?: number;
  /**
   * How many inspectWrite rounds a write may take to reach text the gate
   * allows unchanged. A gate still rewriting after this many fails closed.
   * Default 3, range 1-10.
   */
  contentGateMaxRounds?: number;
  /** Node, text-size and per-principal write-rate caps. See DEFAULT_BOARD_LIMITS. */
  limits?: Partial<BoardLimits>;
  /** Most nodes per read view, with slots reserved for trusted nodes. See DEFAULT_READ_BUDGET. */
  readBudget?: Partial<ReadBudget>;
}

export interface ProposeIntentInput {
  /** Must hold the mission's reason lock. */
  by: Principal;
  text: string;
  target: string;
  tool: string;
  /** Goal ids (spawns) or fact ids (derived_from) this intent comes from. At least one. */
  from: readonly string[];
}

export interface ClaimInput {
  intentId: string;
  by: Principal;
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
  holder?: PrincipalRef;
  /** Whoever claimed this intent most recently. Kept after release, expiry and conclusion. */
  lastHolder?: PrincipalRef;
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

/** Runs a field check and converts a FieldError to a fixed-message BoardError. */
function field<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof FieldError) throw new BoardError('bad_input', err.message);
    throw err;
  }
}

/**
 * Reads every property of a caller's input object exactly once, so a getter
 * or a concurrent mutation cannot show the checks one value and the write
 * another. Arrays are copied too.
 */
function snapshotInput<T extends object>(input: T): Readonly<T> {
  if (input === null || typeof input !== 'object') throw new BoardError('bad_input', 'input must be an object');
  const copy = { ...input } as Record<string, unknown>;
  for (const key of Object.keys(copy)) {
    if (Array.isArray(copy[key])) copy[key] = Object.freeze([...(copy[key] as unknown[])]);
  }
  return Object.freeze(copy) as Readonly<T>;
}

export type QuarantineReason =
  | 'unverified'
  | 'not_authorized'
  | 'out_of_scope'
  | 'reason_lock'
  | 'not_claimable'
  | 'not_held'
  | 'content_rejected'
  | 'content_changed'
  | 'content_gate_failed'
  | 'depends_on_quarantined';

/** A journal record skipped on replay. */
export interface QuarantinedRecord {
  readonly seq: number;
  readonly type: BoardEvent['type'];
  readonly reason: QuarantineReason;
}

const REPLAY_TEXT_KIND: Partial<Record<BoardEvent['type'], InvestigationKind>> = {
  goal_added: 'goal',
  intent_proposed: 'intent',
  fact_recorded: 'fact',
  hint_added: 'hint',
};

/** What events() exposes about one journaled event. No free text. */
export type BoardEventSummary = Readonly<Omit<BoardEvent, 'text'> & { textLength?: number }>;

function summarizeEvent(event: BoardEvent): BoardEventSummary {
  const copy = structuredClone(event) as BoardEvent & { text?: string; textLength?: number };
  if (typeof copy.text === 'string') {
    copy.textLength = copy.text.length;
    delete copy.text;
  }
  return Object.freeze(copy) as BoardEventSummary;
}

/**
 * Which budget an event draws on. Worker lifecycle and write events stop
 * short of the caps; human events and housekeeping (expiry, lease drops,
 * the ungated marker) may use the reserve.
 */
function eventClass(event: BoardEvent): 'human' | 'worker' | 'system' {
  if (event.type === 'intent_expired' || event.type === 'reason_expired') return 'system';
  const by = (event as { by?: PrincipalRef }).by;
  if (!by) return 'system';
  return by.kind === 'human' ? 'human' : 'worker';
}

const ref = (principal: Principal): PrincipalRef => ({ kind: principal.kind, id: principal.id });
const refKey = (principal: PrincipalRef): string => `${principal.kind}:${principal.id}`;
const sameRef = (a: PrincipalRef | undefined, b: PrincipalRef): boolean => !!a && a.kind === b.kind && a.id === b.id;
const worst = (...taints: (NodeTaint | undefined)[]): NodeTaint => (taints.every((t) => t === 'trusted') ? 'trusted' : 'tainted');

// ---------------------------------------------------------------------------
// View provenance brand (Auditor r3-L5; bound to board and mission in Round 7)
// ---------------------------------------------------------------------------
// `renderBoardPrompt` renders operator-origin nodes as trusted context, so it only renders a view
// that came out of THIS board's read(). Membership is tracked here, in a module-private WeakMap
// keyed on object identity, and the brand records which board minted it and for which mission. The
// minting function below is not exported, so no other module can brand a view; the only export is
// the read-only check. A view minted by another board (even one with the same mission id), or one
// whose mission differs, is not accepted (Auditor r6 NIT2 / TW r6 N-1). The WeakRef lets a branded
// view and its board be collected independently.
const VIEW_BRANDS = new WeakMap<object, { board: WeakRef<object>; missionId: string }>();

function brandView<T extends BoardView>(board: InvestigationBoard, view: T): T {
  VIEW_BRANDS.set(view, { board: new WeakRef(board), missionId: board.missionId });
  return view;
}

/** 'ok' only for the exact view object `board.read()` returned, for this board and its mission. */
export function viewBrandStatus(view: unknown, board: InvestigationBoard): 'ok' | 'foreign' | 'unbranded' {
  if (typeof view !== 'object' || view === null) return 'unbranded';
  const brand = VIEW_BRANDS.get(view);
  if (!brand) return 'unbranded';
  const sameBoard = brand.board.deref() === board;
  const sameMission = brand.missionId === board.missionId && (view as { missionId?: unknown }).missionId === board.missionId;
  return sameBoard && sameMission ? 'ok' : 'foreign';
}

export class InvestigationBoard {
  readonly missionId: string;
  #graph: InvestigationGraph;
  readonly #intents = new Map<string, IntentRecord>();
  readonly #claims: LeaseTable;
  readonly #reasonLock: LeaseTable;
  readonly #gate: ClaimGate;
  readonly #content: BoardContentGate;
  readonly #clock: Clock;
  readonly #journal: BoardEvent[] = [];
  readonly #authority: BoardAuthority;
  #seq = 0;
  #tail: Promise<void> = Promise.resolve();
  #store?: BoardStore;
  #unflushed: BoardEvent[] = [];
  #storeFailure?: Error;
  readonly #quarantine: QuarantinedRecord[] = [];
  #closed = false;
  readonly #ungated: boolean;
  readonly #gateTimeoutMs: number;
  readonly #gateMaxRounds: number;
  readonly #limits: Readonly<BoardLimits>;
  readonly #readBudget: Readonly<ReadBudget>;
  readonly #writeRate: WriteRate;
  readonly #policyVersion?: string;
  readonly #verdictCache = new Map<string, BoardView>();
  #nodeCount = 0;
  /** Journal records this board's journal holds, including quarantined ones the store still has. */
  #eventTotal = 0;
  #textBytes = 0;
  #ungatedJournaled = false;

  constructor(options: BoardOptions) {
    this.missionId = field(() => checkField(options.missionId, ID_FIELD, 'missionId'));
    if (!(options.authority instanceof BoardAuthority)) {
      throw new BoardError('bad_input', 'a BoardAuthority is required');
    }
    this.#authority = options.authority;
    // Monotonic: a clock stepping back cannot keep a lease alive, and a non-finite reading refuses before any change.
    const mono = monotonicClock(options.clock ?? monotonicNow);
    this.#clock = () => {
      try {
        return mono();
      } catch {
        throw new BoardError('bad_input', 'board clock returned an invalid time');
      }
    };
    this.#graph = new InvestigationGraph(options.assetIds ?? []);
    this.#claims = new LeaseTable({ ttlMs: options.claimTtlMs ?? DEFAULT_CLAIM_TTL_MS, clock: this.#clock });
    this.#reasonLock = new LeaseTable({ ttlMs: options.reasonTtlMs ?? DEFAULT_REASON_TTL_MS, clock: this.#clock });
    this.#gate = this.#newClaimGate(options);
    const gate = options.contentGate;
    if (!gate || typeof gate.inspectWrite !== 'function' || typeof gate.inspectRead !== 'function') {
      throw new BoardError('bad_input', 'a contentGate is required (use UNSAFE_NO_CONTENT_GATE to opt out explicitly)');
    }
    this.#content = gate;
    this.#ungated = isUnsafeNoContentGate(gate);
    if (this.#ungated) {
      // Loud, unconditional warning at construction: this board has NO content gate, so board
      // text is not scanned for prompt injection or exfiltration. Only tests ever opt into this
      // (UNSAFE_NO_CONTENT_GATE); server, CLI and swarm always pass a real ScpBoardGate (Auditor r3-L5).
      console.warn('[t3mp3st] SECURITY: investigation board constructed with UNSAFE_NO_CONTENT_GATE - board content is NOT scanned for injection or exfiltration. Tests only; never run this in production.');
    }
    const timeout = options.contentGateTimeoutMs ?? DEFAULT_CONTENT_GATE_TIMEOUT_MS;
    if (!Number.isFinite(timeout) || timeout <= 0 || timeout > MAX_TIMER_MS) throw new BoardError('bad_input', `contentGateTimeoutMs must be a positive number up to ${MAX_TIMER_MS}`);
    this.#gateTimeoutMs = timeout;
    const rounds = options.contentGateMaxRounds ?? DEFAULT_CONTENT_GATE_MAX_ROUNDS;
    if (!Number.isInteger(rounds) || rounds < 1 || rounds > 10) throw new BoardError('bad_input', 'contentGateMaxRounds must be an integer from 1 to 10');
    this.#gateMaxRounds = rounds;
    try {
      this.#limits = resolveLimits(options.limits);
      this.#readBudget = resolveReadBudget(options.readBudget);
    } catch {
      throw new BoardError('bad_input', 'board limits or read budget malformed');
    }
    this.#writeRate = new WriteRate(this.#limits.writesPerWindow, this.#limits.windowMs);
    const version = (gate as { policyVersion?: unknown }).policyVersion;
    if (typeof version === 'string' && version !== '') this.#policyVersion = version;
  }

  /**
   * Opens a board backed by `store`, replaying its journal first.
   *
   * Claims and the reason lock are not carried across a restart: any intent
   * still claimed in the journal is reopened (journaled as
   * leases_dropped_on_open), because no worker can still be heartbeating
   * a lease from a previous process.
   *
   * If the replay fails, the store is closed (its writer lock released)
   * before the error is thrown, so the caller can fix the cause and open
   * a new store on the same journal.
   */
  static async open(options: BoardOptions, store: BoardStore): Promise<InvestigationBoard> {
    const board = new InvestigationBoard(options);
    try {
      await board.#replayFrom(store);
    } catch (err) {
      // No board will exist to close the store, so release its writer lock here.
      await store.close?.().catch(() => undefined);
      throw err;
    }
    return board;
  }

  /**
   * Rebuilds state from the journal. Nothing in it is trusted as-is:
   *   - records the store cannot verify (bad or missing MAC) are quarantined;
   *   - every text is re-run through inspectWrite (source 'replay') and must
   *     come back allowed and unchanged;
   *   - authority is re-checked against the replayed state: goals and hints
   *     need a human, proposals an in-scope target and the reason lock at
   *     that point, claims an in-scope target and an open intent, and facts,
   *     releases and conclusions the claim holder;
   *   - tier and humanApproved are recomputed / cleared, never read back;
   *   - records that depend on a quarantined record are quarantined too.
   * Quarantined records are skipped (listed by quarantined(), without text).
   * A wrong mission, out-of-order sequence or a verified record that does
   * not apply still fails the whole replay.
   */
  async #replayFrom(store: BoardStore): Promise<void> {
    if (this.#store || this.#journal.length > 0) throw new BoardError('replay_failed', 'board already has state');
    const records = await store.load();
    let last = 0;
    const lost = new Set<string>();
    let reasonHolder: PrincipalRef | undefined;
    for (const { event: stored, verified } of records) {
      if (stored.missionId !== this.missionId) {
        throw new BoardError('replay_failed', `journal event ${stored.seq} belongs to another mission`);
      }
      if (stored.seq <= last) throw new BoardError('replay_failed', `journal seq ${stored.seq} is out of order`);
      last = stored.seq;
      this.#seq = Math.max(this.#seq, stored.seq);
      const checked = verified ? await this.#replayCheck(stored, lost, reasonHolder) : { reason: 'unverified' as const };
      if ('reason' in checked) {
        this.#quarantine.push(Object.freeze({ seq: stored.seq, type: stored.type, reason: checked.reason }));
        if ('nodeId' in stored && NODE_EVENTS.has(stored.type)) lost.add(stored.nodeId);
        continue;
      }
      const event = checked.event;
      try {
        this.#apply(event);
      } catch (err) {
        throw new BoardError('replay_failed', `journal event ${event.seq} does not apply`, err);
      }
      this.#journal.push(structuredClone(event));
      if (event.type === 'reason_acquired') reasonHolder = { ...event.by };
      if (event.type === 'reason_released' || event.type === 'reason_expired') reasonHolder = undefined;
    }
    this.#eventTotal = records.length;
    this.#store = store;
    const stillClaimed = [...this.#intents.values()].filter((record) => record.status === 'claimed').map((record) => record.id);
    if (stillClaimed.length > 0) {
      await this.#exclusive(() => {
        this.#commit({ type: 'leases_dropped_on_open', intentIds: stillClaimed });
      });
    }
  }

  /** Re-validates one verified journal record. Returns the event to apply, or why it is quarantined. */
  async #replayCheck(event: BoardEvent, lost: ReadonlySet<string>, reasonHolder: PrincipalRef | undefined): Promise<{ event: BoardEvent } | { reason: QuarantineReason }> {
    const refs: string[] = [];
    if ('intentId' in event) refs.push(event.intentId);
    if (event.type === 'anchor_added') refs.push(event.nodeId);
    if (event.type === 'hint_added' && event.about !== undefined) refs.push(event.about);
    if (event.type === 'intent_proposed') refs.push(...event.from.map((source) => source.nodeId));
    if (refs.some((id) => lost.has(id))) return { reason: 'depends_on_quarantined' };

    switch (event.type) {
      case 'goal_added':
      case 'hint_added':
        if (event.by.kind !== 'human') return { reason: 'not_authorized' };
        break;
      case 'intent_proposed': {
        let canonical: string;
        try {
          canonical = canonicalIntentTarget(event.target);
        } catch {
          return { reason: 'out_of_scope' };
        }
        if (canonical !== event.target || !this.#gate.inScope(canonical)) return { reason: 'out_of_scope' };
        if (!sameRef(reasonHolder, event.by)) return { reason: 'reason_lock' };
        break;
      }
      case 'intent_claimed': {
        const record = this.#intents.get(event.intentId);
        if (!record) break; // fails apply below: a verified record that does not apply
        if (!this.#gate.inScope(record.target)) return { reason: 'out_of_scope' };
        if (record.status !== 'open') return { reason: 'not_claimable' };
        // Tier and approval are never taken from the journal.
        return { event: { ...event, tier: this.#gate.tierFor(record.tool), humanApproved: false } };
      }
      case 'fact_recorded':
      case 'intent_released':
      case 'intent_finished': {
        const record = this.#intents.get(event.intentId);
        if (!record) break;
        if (record.status !== 'claimed' || !sameRef(record.holder, event.by)) return { reason: 'not_held' };
        break;
      }
      case 'finding_linked': {
        const record = this.#intents.get(event.intentId);
        if (!record) break;
        if (event.by.kind !== 'human' && !sameRef(record.lastHolder, event.by)) return { reason: 'not_held' };
        break;
      }
      case 'anchor_added': {
        if (event.by.kind === 'human') break;
        const owner = this.#intentOfNode(event.nodeId);
        const record = owner === undefined ? undefined : this.#intents.get(owner);
        if (!record || !sameRef(record.lastHolder, event.by)) return { reason: 'not_authorized' };
        break;
      }
      case 'leases_dropped_on_open': {
        const intentIds = event.intentIds.filter((id) => !lost.has(id));
        return { event: { ...event, intentIds } };
      }
      default:
        break;
    }

    if ('text' in event) {
      const kind = REPLAY_TEXT_KIND[event.type];
      if (kind) {
        const origin: NodeOrigin = event.type === 'fact_recorded' ? 'tool' : this.#originOf(event.by);
        const fields = event.type === 'intent_proposed' ? { target: event.target, tool: event.tool } : undefined;
        try {
          const screened = await this.#screenWrite(kind, event.by, origin, event.text, fields, 'replay');
          if (screened !== event.text) return { reason: 'content_changed' };
        } catch (err) {
          if (err instanceof BoardError && err.code === 'content_rejected') return { reason: 'content_rejected' };
          if (err instanceof BoardError) return { reason: 'content_gate_failed' };
          throw err;
        }
      }
    }
    return { event };
  }

  /** Journal records skipped on open, with the reason. No text. */
  quarantined(): readonly QuarantinedRecord[] {
    return [...this.#quarantine];
  }

  // ---------------------------------------------------------------------------
  // Writes
  // ---------------------------------------------------------------------------

  /** Goals come from human operators only. */
  async addGoal(rawInput: { by: Principal; text: string }): Promise<InvestigationNode> {
    const input = snapshotInput(rawInput);
    const by = this.#requirePrincipal(input.by, 'human');
    this.#takeWrite(by);
    const text = await this.#screenWrite('goal', by, 'operator_human', input.text);
    const event = await this.#exclusive(() => this.#commit({ type: 'goal_added', nodeId: randomUUID(), by: ref(by), text }));
    return this.#nodeFor(event);
  }

  async proposeIntent(rawInput: ProposeIntentInput): Promise<InvestigationNode> {
    const input = snapshotInput(rawInput);
    const by = this.#requirePrincipal(input.by);
    this.#takeWrite(by);
    const target = field(() => canonicalIntentTarget(input.target));
    const tool = field(() => checkField(input.tool, TOOL_FIELD, 'tool'));
    if (!Array.isArray(input.from) || input.from.length === 0 || input.from.length > 16) {
      throw new BoardError('bad_input', 'an intent needs one to 16 goals or facts to come from');
    }
    const fromIds = input.from.map((id) => field(() => checkField(id, ID_FIELD, 'from')));
    if (!this.#gate.inScope(target)) {
      throw new BoardError('out_of_scope', 'target not in authorized scope');
    }
    // Structural checks first, so a caller who could never write does not reach the content gate.
    this.#precheckReasonHolder(by);
    this.#sourcesFor(fromIds);
    const origin: NodeOrigin = by.kind === 'human' ? 'operator_human' : 'llm_worker';
    const text = await this.#screenWrite('intent', by, origin, input.text, { target, tool });
    const event = await this.#exclusive(() => {
      // Re-checked under the lock: the gate ran outside it and state may have moved.
      this.#requireReasonHolder(by);
      const from = this.#sourcesFor(fromIds);
      return this.#commit({ type: 'intent_proposed', nodeId: randomUUID(), by: ref(by), text, target, tool, from });
    });
    return this.#nodeFor(event);
  }

  /**
   * Claims an open intent. Scope, risk tier and (for high tier) human
   * approval are checked first; the claim is then re-validated under the
   * board lock so a racing worker cannot double-claim.
   */
  async claimIntent(rawInput: ClaimInput): Promise<ClaimResult> {
    const input = snapshotInput(rawInput);
    const by = this.#requirePrincipal(input.by);
    const intentId = field(() => checkField(input.intentId, ID_FIELD, 'intentId'));
    const archetype = input.workerArchetype === undefined ? undefined : field(() => checkField(input.workerArchetype, ARCHETYPE_FIELD, 'workerArchetype'));
    // Read-only look before the gate; the real check repeats under the lock.
    const before = this.#claimable(intentId, by);
    if (typeof before === 'string') return { ok: false, reason: before };
    // A claim that goes on to the gate counts against the principal's rate, like any journaled write.
    this.#takeWrite(by);

    const decision = await this.#gate.check({
      missionId: this.missionId,
      intentId: before.id,
      worker: by.id,
      workerArchetype: archetype,
      target: before.target,
      tool: before.tool,
    });
    if (!decision.allowed) {
      return { ok: false, reason: decision.reason ?? 'claim refused', decision };
    }

    return this.#exclusive(() => {
      const record = this.#claimable(intentId, by);
      if (typeof record === 'string') return { ok: false as const, reason: record, decision };
      if (!this.#gate.inScope(record.target)) {
        return { ok: false as const, reason: 'target not in authorized scope', decision };
      }
      // Journal any stale claim's expiry before the new claim.
      this.#reapLocked();
      // Journal first: if the event is refused, no lease is left behind.
      this.#commit({ type: 'intent_claimed', intentId: record.id, by: ref(by), tier: decision.tier, humanApproved: decision.humanApproved });
      this.#claims.acquire(record.id, principalKey(by));
      return { ok: true as const, intent: this.#intentState(record), decision };
    });
  }

  async heartbeatIntent(intentId: string, byInput: Principal): Promise<IntentState> {
    const by = this.#requirePrincipal(byInput);
    return this.#exclusive(() => {
      const record = this.#requireIntent(intentId);
      this.#requireLiveClaim(record, by);
      this.#leaseOp(() => this.#claims.heartbeat(record.id, principalKey(by)));
      return this.#intentState(record);
    });
  }

  async releaseIntent(intentId: string, byInput: Principal): Promise<IntentState> {
    const by = this.#requirePrincipal(byInput);
    this.#takeWrite(by);
    return this.#exclusive(() => {
      const record = this.#requireIntent(intentId);
      this.#reapLocked();
      this.#assertEventRoom(by.kind);
      this.#leaseOp(() => this.#claims.release(record.id, principalKey(by)));
      this.#commit({ type: 'intent_released', intentId: record.id, by: ref(by) });
      return this.#intentState(record);
    });
  }

  async concludeIntent(intentId: string, byInput: Principal): Promise<IntentState> {
    const by = this.#requirePrincipal(byInput);
    this.#takeWrite(by);
    return this.#exclusive(() => {
      const record = this.#requireIntent(intentId);
      this.#requireLiveClaim(record, by);
      this.#assertEventRoom(by.kind);
      this.#claims.release(record.id, principalKey(by));
      this.#commit({ type: 'intent_finished', intentId: record.id, by: ref(by) });
      return this.#intentState(record);
    });
  }

  /** Deposits a fact yielded by an intent. Only the principal holding a live claim may do this. */
  async recordFact(rawInput: { intentId: string; by: Principal; text: string }): Promise<InvestigationNode> {
    const input = snapshotInput(rawInput);
    const by = this.#requirePrincipal(input.by);
    this.#takeWrite(by);
    const intentId = field(() => checkField(input.intentId, ID_FIELD, 'intentId'));
    this.#precheckLiveClaim(this.#requireIntent(intentId), by);
    const text = await this.#screenWrite('fact', by, 'tool', input.text);
    const event = await this.#exclusive(() => {
      const record = this.#requireIntent(intentId);
      this.#requireLiveClaim(record, by);
      return this.#commit({ type: 'fact_recorded', nodeId: randomUUID(), intentId: record.id, by: ref(by), text });
    });
    return this.#nodeFor(event);
  }

  /**
   * Links an evidence-vault finding id to the intent that proved it. Verification stays with the quote gate.
   * Only a human principal, or the intent's last holder (who may still link after releasing or concluding it), may link.
   */
  async linkFinding(rawInput: { intentId: string; by: Principal; findingRef: string }): Promise<InvestigationNode> {
    const input = snapshotInput(rawInput);
    const by = this.#requirePrincipal(input.by);
    this.#takeWrite(by);
    const intentId = field(() => checkField(input.intentId, ID_FIELD, 'intentId'));
    const findingRef = field(() => checkField(input.findingRef, FINDING_REF_FIELD, 'findingRef'));
    const event = await this.#exclusive(() => {
      const record = this.#requireIntent(intentId);
      this.#requireCurator(record, by);
      return this.#commit({ type: 'finding_linked', nodeId: randomUUID(), intentId: record.id, by: ref(by), findingRef });
    });
    return this.#nodeFor(event);
  }

  /** Human judgment, any time. Human principals only. Never waits on a claim, a lease or the reason lock. */
  async addHint(rawInput: { by: Principal; text: string; about?: string }): Promise<InvestigationNode> {
    const input = snapshotInput(rawInput);
    const by = this.#requirePrincipal(input.by, 'human');
    this.#takeWrite(by);
    if (input.about !== undefined) {
      field(() => checkField(input.about, ID_FIELD, 'about'));
      this.#checkHintTarget(input.about);
    }
    const text = await this.#screenWrite('hint', by, 'operator_human', input.text);
    const event = await this.#exclusive(() => {
      if (input.about !== undefined) this.#checkHintTarget(input.about);
      return this.#commit({ type: 'hint_added', nodeId: randomUUID(), by: ref(by), text, about: input.about });
    });
    return this.#nodeFor(event);
  }

  /** Anchors a node to a known asset. Same rule as linkFinding: a human, or the last holder of the node's intent. */
  async anchor(rawInput: { nodeId: string; assetId: string; by: Principal }): Promise<void> {
    const input = snapshotInput(rawInput);
    const by = this.#requirePrincipal(input.by);
    this.#takeWrite(by);
    const nodeId = field(() => checkField(input.nodeId, ID_FIELD, 'nodeId'));
    const assetId = field(() => checkField(input.assetId, ID_FIELD, 'assetId'));
    await this.#exclusive(() => {
      if (!this.#graph.getNode(nodeId)) throw new BoardError('not_found', 'no such node');
      if (by.kind !== 'human') {
        const owner = this.#intentOfNode(nodeId);
        this.#requireCurator(owner === undefined ? undefined : this.#intents.get(owner), by);
      }
      try {
        this.#commit({ type: 'anchor_added', nodeId, assetId, by: ref(by) });
      } catch (err) {
        // The graph refuses a node kind that cannot be anchored or an unknown asset. Nothing was journaled.
        if (err instanceof Error && !(err instanceof BoardError)) throw new BoardError('illegal', 'anchor rejected');
        throw err;
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Reason lock (one per mission)
  // ---------------------------------------------------------------------------

  async acquireReason(byInput: Principal): Promise<ReasonLockState> {
    const by = this.#requirePrincipal(byInput);
    this.#takeWrite(by);
    return this.#exclusive(() => {
      this.#reapLocked();
      const current = this.#reasonLock.get(this.missionId);
      if (current && current.holder !== principalKey(by)) {
        throw new BoardError('reason_lock', 'another principal holds the reason lock for this mission');
      }
      if (!current) this.#commit({ type: 'reason_acquired', by: ref(by) });
      const lease = this.#reasonLock.acquire(this.missionId, principalKey(by));
      return this.#reasonState(lease);
    });
  }

  async heartbeatReason(byInput: Principal): Promise<ReasonLockState> {
    const by = this.#requirePrincipal(byInput);
    return this.#exclusive(() => {
      this.#requireReasonHolder(by, 'not_held');
      return this.#reasonState(this.#leaseOp(() => this.#reasonLock.heartbeat(this.missionId, principalKey(by))));
    });
  }

  async releaseReason(byInput: Principal): Promise<void> {
    const by = this.#requirePrincipal(byInput);
    this.#takeWrite(by);
    await this.#exclusive(() => {
      this.#reapLocked();
      this.#assertEventRoom(by.kind);
      this.#leaseOp(() => this.#reasonLock.release(this.missionId, principalKey(by)));
      this.#commit({ type: 'reason_released', by: ref(by) });
    });
  }

  /**
   * Waits for pending writes, then releases the store (its writer lock).
   * The board refuses writes afterwards.
   */
  async close(): Promise<void> {
    await this.#exclusive(async () => {
      this.#closed = true;
      await this.#store?.close?.();
    });
  }

  /** Frees stale claims and a stale reason lock. Returns the intent ids reopened. */
  async reap(): Promise<string[]> {
    return this.#exclusive(() => this.#reapLocked());
  }

  // ---------------------------------------------------------------------------
  // Reads
  // ---------------------------------------------------------------------------

  /** The board as `by` may see it, after the content gate. Use this for agent prompts. */
  async read(byInput: Principal): Promise<BoardView> {
    const by = this.#requirePrincipal(byInput);
    // Side-effect free: no reaping, no journaling. Expired leases show as open in the snapshot.
    const view = this.#budgeted(this.#snapshot());
    const cacheKey = this.#verdictCacheKey(by, view);
    const cached = cacheKey ? this.#verdictCache.get(cacheKey) : undefined;
    if (cached) return brandView(this, deepFreeze({ ...structuredClone(cached), generatedAt: view.generatedAt }));
    // The gate gets its own copy; its verdict is checked against `view`.
    const offered = structuredClone(view);
    const verdict = await this.#gated(async () => {
      const shape = checkReadVerdictShape(await this.#content.inspectRead({ sink: 'llm_context', missionId: this.missionId, reader: by.id, principal: ref(by), view: offered }));
      return shape.action === 'allow' ? { action: 'allow' as const, view: checkReadView(view, shape.view) } : shape;
    });
    if (verdict.action !== 'allow') {
      throw new BoardError('content_rejected', 'board read refused', { reason: verdict.reason });
    }
    if (cacheKey) {
      if (this.#verdictCache.size >= VERDICT_CACHE_SIZE) this.#verdictCache.delete(this.#verdictCache.keys().next().value as string);
      this.#verdictCache.set(cacheKey, verdict.view);
    }
    return brandView(this, verdict.view);
  }

  /** Exports the graph as `by` may see it. Goes through read(), so the content gate applies. */
  async export(by: Principal, format: BoardExportFormat = 'json'): Promise<string> {
    return exportBoard(await this.read(by), format);
  }

  /**
   * Metadata for every journaled event, in order: type, sequence, time,
   * principal and structured ids. Free text never leaves this way (only its
   * length); content goes out through read(), behind the content gate.
   */
  events(): BoardEventSummary[] {
    return this.#journal.map((event) => summarizeEvent(event));
  }

  // ---------------------------------------------------------------------------
  // Internals
  // ---------------------------------------------------------------------------

  /** Applies the read budget and records how many nodes were left out. */
  #budgeted(view: BoardView): BoardView {
    const { view: trimmed, omitted } = applyReadBudget(view, this.#readBudget);
    return omitted > 0 ? { ...trimmed, omittedNodes: omitted } : trimmed;
  }

  /**
   * Cache key for a read verdict: only when the gate declares a
   * policyVersion. Covers the policy version, the reader and the view
   * content (not its timestamp), so any change to either misses.
   */
  #verdictCacheKey(by: Principal, view: BoardView): string | undefined {
    if (this.#policyVersion === undefined) return undefined;
    const { generatedAt: _omit, ...content } = view;
    void _omit;
    return createHash('sha256').update(JSON.stringify([this.#policyVersion, principalKey(by), content])).digest('hex');
  }

  /** Counts a write against `by`'s rate window. Runs before the content gate. */
  #takeWrite(by: Principal): void {
    const now = this.#clock();
    if (!Number.isFinite(now) || !this.#writeRate.take(principalKey(by), now)) {
      throw new BoardError('limit_reached', 'write rate limit reached');
    }
  }

  /**
   * Refuses an event that would pass the node, text or journal-event caps.
   * Worker events stop short of each cap, so human hints and goals (and
   * housekeeping such as lease expiry) still fit after a worker has used
   * everything it is allowed. A refusal is a plain limit_reached: it throws
   * before anything is applied or journaled and does not latch the board.
   */
  #checkCapacity(event: BoardEvent): void {
    this.#assertEventRoom(eventClass(event));
    if (!NODE_EVENTS.has(event.type)) return;
    const worker = eventClass(event) === 'worker';
    const text = (event as { text?: string }).text;
    const nodeCap = this.#limits.maxNodes - (worker ? effectiveReserve(this.#limits.humanNodeReserve, this.#limits.maxNodes) : 0);
    if (this.#nodeCount + 1 > nodeCap) throw new BoardError('limit_reached', 'board node limit reached');
    const textCap = this.#limits.maxTextBytes - (worker ? Math.floor(this.#limits.maxTextBytes / 10) : 0);
    if (text !== undefined && this.#textBytes + Buffer.byteLength(text) > textCap) {
      throw new BoardError('limit_reached', 'board text limit reached');
    }
  }

  /** Throws limit_reached when no journal room is left for `who`. Call before changing any state. */
  #assertEventRoom(who: 'human' | 'worker' | 'system'): void {
    const storeCap = this.#store?.maxEvents;
    const cap = storeCap === undefined ? this.#limits.maxEvents : Math.min(this.#limits.maxEvents, storeCap);
    const reserve = who === 'worker' ? effectiveReserve(this.#limits.humanEventReserve, cap) : 0;
    if (this.#eventTotal + 1 > cap - reserve) throw new BoardError('limit_reached', 'board event limit reached');
  }

  #snapshot(): BoardView {
    const reason = this.#reasonLock.get(this.missionId);
    return {
      missionId: this.missionId,
      generatedAt: new Date(this.#clock()).toISOString(),
      contentGate: this.#ungated ? 'none' : 'configured',
      nodes: this.#graph.listNodes(),
      edges: this.#graph.listEdges(),
      anchors: this.#graph.listAnchors(),
      intents: [...this.#intents.values()].map((record) => this.#intentState(record)),
      reason: reason ? this.#reasonState(reason) : undefined,
    };
  }

  #newClaimGate(options: BoardOptions): ClaimGate {
    try {
      return new ClaimGate({ scope: options.scope, riskTiers: options.riskTiers, hitl: options.hitl, approvalTimeoutMs: options.approvalTimeoutMs, maxPendingApprovals: options.maxPendingApprovals });
    } catch {
      throw new BoardError('bad_input', 'approvalTimeoutMs or maxPendingApprovals is malformed');
    }
  }

  /** Accepts only principals minted by this board's authority, optionally of one kind. */
  #requirePrincipal(principal: unknown, kind?: Principal['kind']): Principal {
    if (!this.#authority.owns(principal)) {
      throw new BoardError('not_authorized', 'caller is not a principal of this board');
    }
    if (kind && principal.kind !== kind) {
      throw new BoardError('not_authorized', `only ${kind} principals may do this`);
    }
    return principal;
  }

  /**
   * Runs `raw` through inspectWrite until the gate returns it unchanged, so
   * only a text the gate allows as-is is stored. A gate that keeps changing
   * the text for contentGateMaxRounds rounds fails closed.
   */
  async #screenWrite(
    kind: InvestigationKind,
    by: PrincipalRef,
    origin: NodeOrigin,
    raw: unknown,
    fields?: Record<string, string>,
    source: 'live' | 'replay' = 'live',
  ): Promise<string> {
    let text = requireText(raw, `${kind} text`);
    if (text.length > MAX_BOARD_TEXT_LENGTH) throw new BoardError('bad_input', `${kind} text too long`);
    const frozenFields = fields ? Object.freeze({ ...fields }) : undefined;
    for (let round = 0; round < this.#gateMaxRounds; round++) {
      const current = text;
      const verdict = await this.#gated(async () =>
        checkWriteVerdict(
          await this.#content.inspectWrite({
            sink: 'state',
            missionId: this.missionId,
            kind,
            author: by.id,
            principal: { kind: by.kind, id: by.id },
            origin,
            text: current,
            fields: frozenFields,
            source,
          }),
        ),
      );
      if (verdict.action !== 'allow') {
        throw new BoardError('content_rejected', 'board write refused', { reason: verdict.reason });
      }
      const screened = requireText(verdict.text, `${kind} text`);
      if (screened.length > MAX_BOARD_TEXT_LENGTH) throw new BoardError('bad_input', `${kind} text too long`);
      if (screened === current) return screened;
      text = screened;
    }
    throw new BoardError('content_gate_failed', 'content gate failed');
  }

  /** Calls the content gate under its deadline. Throws, timeouts and malformed verdicts all become content_gate_failed. */
  async #gated<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await callGate(fn, this.#gateTimeoutMs);
    } catch (err) {
      if (err instanceof ContentGateFailure) throw new BoardError('content_gate_failed', 'content gate failed');
      throw err;
    }
  }

  /**
   * Runs `fn` alone, then persists whatever it journaled, in order. If the
   * store fails, the board refuses all later writes: memory is ahead of
   * disk and continuing would make the journal lie.
   */
  #exclusive<T>(fn: () => T | Promise<T>): Promise<T> {
    const guarded = async (): Promise<T> => {
      if (this.#closed) throw new BoardError('store_failed', 'board is closed');
      if (this.#storeFailure) {
        throw new BoardError('store_failed', 'board journal failed earlier', this.#storeFailure);
      }
      try {
        this.#noteUngated();
        return await fn();
      } finally {
        await this.#flush();
      }
    };
    const run = this.#tail.then(guarded, guarded);
    this.#tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**
   * Validates the final event (schema, field grammars and serialized size)
   * before anything changes, then applies and journals it. If validation or
   * apply throws, only this call fails: nothing is journaled, the sequence
   * number is not consumed, and the board stays usable.
   */
  #commit(body: BoardEventBody): BoardEvent {
    const event = this.#stamp(body);
    try {
      validateBoardEvent(event);
      if (Buffer.byteLength(JSON.stringify(event)) > MAX_JOURNAL_LINE_BYTES) {
        throw new BoardStoreError('event too large for the journal');
      }
    } catch (err) {
      if (err instanceof BoardStoreError) throw new BoardError('bad_input', 'board event refused before it was applied');
      throw err;
    }
    this.#checkCapacity(event);
    const previousSeq = this.#seq;
    try {
      this.#apply(event);
    } catch (err) {
      this.#seq = previousSeq; // a refused event does not consume its sequence number
      throw err;
    }
    this.#journal.push(event);
    this.#eventTotal++;
    if (this.#store) this.#unflushed.push(event);
    return event;
  }

  /** Journals, once per board instance, that this board runs without a content gate. */
  #noteUngated(): void {
    if (this.#ungated && !this.#ungatedJournaled) {
      this.#ungatedJournaled = true;
      this.#commit({ type: 'board_opened_ungated' });
    }
  }

  async #flush(): Promise<void> {
    if (!this.#store || this.#unflushed.length === 0) return;
    const batch = this.#unflushed;
    this.#unflushed = [];
    try {
      await this.#store.append(batch);
    } catch (err) {
      this.#storeFailure = err instanceof Error ? err : new Error(String(err));
      throw new BoardError('store_failed', 'board journal write failed', this.#storeFailure);
    }
  }

  #stamp(body: BoardEventBody): BoardEvent {
    const now = this.#clock();
    if (!Number.isFinite(now)) throw new BoardError('bad_input', 'board clock returned an invalid time');
    return { v: BOARD_EVENT_VERSION, seq: this.#seq + 1, at: new Date(now).toISOString(), missionId: this.missionId, ...body } as BoardEvent;
  }

  /** Origin of a node written by `by`: humans are operator_human, workers llm_worker. */
  #originOf(by: PrincipalRef): NodeOrigin {
    return by.kind === 'human' ? 'operator_human' : 'llm_worker';
  }

  /** Taint for a node: tainted on an ungated board, for non-human origins, or when any source is tainted. */
  #taintOf(origin: NodeOrigin, sources: (string | undefined)[] = []): NodeTaint {
    if (this.#ungated || origin !== 'operator_human') return 'tainted';
    return worst(...sources.map((id) => (id === undefined ? 'trusted' : this.#graph.getNode(id)?.taint ?? 'tainted')));
  }

  /**
   * Applies an event to graph and intent state. Origin and taint are derived
   * here from the principal kind, node kind and sources, never read from the
   * event. Lease tables are live-only and handled by callers.
   */
  #apply(event: BoardEvent): void {
    this.#applyEvent(event);
    if (NODE_EVENTS.has(event.type)) {
      this.#nodeCount++;
      const text = (event as { text?: string }).text;
      if (text !== undefined) this.#textBytes += Buffer.byteLength(text);
    }
  }

  #applyEvent(event: BoardEvent): void {
    this.#seq = Math.max(this.#seq, event.seq);
    switch (event.type) {
      case 'goal_added': {
        if (event.by.kind !== 'human') throw new BoardError('not_authorized', 'goals come from human principals');
        this.#graph.restoreNode({ id: event.nodeId, kind: 'goal', label: event.text, creator: event.by.id, createdAt: event.at, origin: 'operator_human', taint: this.#taintOf('operator_human') });
        return;
      }
      case 'intent_proposed': {
        const origin = this.#originOf(event.by);
        const taint = this.#taintOf(origin, event.from.map((source) => source.nodeId));
        this.#graph.restoreNode({ id: event.nodeId, kind: 'intent', label: event.text, creator: event.by.id, createdAt: event.at, origin, taint });
        for (const source of event.from) this.#graph.link(source.nodeId, event.nodeId, source.edge);
        this.#intents.set(event.nodeId, { id: event.nodeId, target: event.target, tool: event.tool, status: 'open' });
        return;
      }
      case 'intent_claimed': {
        const record = this.#requireIntent(event.intentId);
        Object.assign(record, { status: 'claimed', holder: { ...event.by }, lastHolder: { ...event.by }, claimedAt: event.at, tier: event.tier, humanApproved: event.humanApproved });
        return;
      }
      case 'intent_released':
      case 'intent_expired': {
        const record = this.#requireIntent(event.intentId);
        if (record.status === 'claimed') this.#reopen(record);
        return;
      }
      case 'intent_finished': {
        const record = this.#requireIntent(event.intentId);
        record.status = 'concluded';
        record.concludedAt = event.at;
        return;
      }
      case 'fact_recorded':
        // Facts are derived from tool output about the target: always tainted.
        this.#graph.restoreNode({ id: event.nodeId, kind: 'fact', label: event.text, creator: event.by.id, createdAt: event.at, origin: 'tool', taint: 'tainted' });
        this.#graph.link(event.intentId, event.nodeId, 'yields');
        return;
      case 'finding_linked': {
        const origin = this.#originOf(event.by);
        this.#graph.restoreNode({ id: event.nodeId, kind: 'finding', ref: event.findingRef, creator: event.by.id, createdAt: event.at, origin, taint: this.#taintOf(origin, [event.intentId]) });
        this.#graph.link(event.intentId, event.nodeId, 'proves');
        return;
      }
      case 'hint_added':
        if (event.by.kind !== 'human') throw new BoardError('not_authorized', 'hints come from human principals');
        this.#graph.restoreNode({ id: event.nodeId, kind: 'hint', label: event.text, creator: event.by.id, createdAt: event.at, origin: 'operator_human', taint: this.#taintOf('operator_human') });
        if (event.about !== undefined) this.#graph.link(event.nodeId, event.about, 'informs');
        return;
      case 'anchor_added':
        this.#graph.anchor(event.nodeId, event.assetId);
        return;
      case 'leases_dropped_on_open':
        for (const id of event.intentIds) {
          const record = this.#requireIntent(id);
          if (record.status === 'claimed') this.#reopen(record);
        }
        return;
      case 'reason_acquired':
      case 'reason_released':
      case 'reason_expired':
      case 'board_opened_ungated':
        return;
      default: {
        const unknown: never = event;
        throw new BoardError('bad_input', 'unknown board event', { type: (unknown as { type?: unknown }).type });
      }
    }
  }

  #reopen(record: IntentRecord): void {
    record.status = 'open';
    delete record.holder;
    delete record.claimedAt;
    delete record.tier;
    delete record.humanApproved;
  }

  #reapLocked(): string[] {
    const reopened: string[] = [];
    for (const lease of this.#claims.reap()) {
      const record = this.#intents.get(lease.key);
      if (record?.status === 'claimed' && record.holder && refKey(record.holder) === lease.holder) {
        this.#commit({ type: 'intent_expired', intentId: lease.key, by: { ...record.holder } });
        reopened.push(lease.key);
      }
    }
    for (const lease of this.#reasonLock.reap()) {
      this.#commit({ type: 'reason_expired', by: this.#refFromKey(lease.holder) });
    }
    return reopened;
  }

  #refFromKey(key: string): PrincipalRef {
    const at = key.indexOf(':');
    return { kind: key.slice(0, at) as PrincipalRef['kind'], id: key.slice(at + 1) };
  }

  /**
   * Whether `by` may claim `intentId` now. Read-only: a live lease decides
   * first (only unexpired leases count), then the intent must exist and not
   * be finished.
   */
  #claimable(intentId: string, by: Principal): IntentRecord | string {
    const lease = this.#claims.get(intentId);
    if (lease) return lease.holder === principalKey(by) ? 'you already hold this intent' : 'another worker holds this intent';
    const record = this.#intents.get(intentId);
    if (record === undefined || record.status === 'concluded') return record ? 'intent is finished' : 'no such intent';
    return record;
  }

  /** A human may curate any intent; a worker only one it claimed last. */
  #requireCurator(record: IntentRecord | undefined, by: Principal): void {
    if (by.kind === 'human') return;
    if (!record || !sameRef(record.lastHolder, ref(by))) {
      throw new BoardError('not_held', 'principal is not the last holder of this intent');
    }
  }

  /** The intent a node belongs to: itself, or the intent that yielded or proved it. Goals and hints belong to none. */
  #intentOfNode(nodeId: string): string | undefined {
    if (this.#intents.has(nodeId)) return nodeId;
    return this.#graph.listEdges().find((edge) => edge.to === nodeId && (edge.kind === 'yields' || edge.kind === 'proves'))?.from;
  }

  #requireIntent(intentId: string): IntentRecord {
    const record = this.#intents.get(intentId);
    if (!record) throw new BoardError('not_found', 'no such intent');
    return record;
  }

  /** Reaps first, so a claim whose heartbeat went stale is reported as expired and reopened. */
  #requireLiveClaim(record: IntentRecord, by: Principal): void {
    if (record.status === 'concluded') throw new BoardError('concluded', 'intent is finished');
    const reopened = this.#reapLocked();
    if (reopened.includes(record.id) && !this.#claims.get(record.id)) {
      throw new BoardError('expired', 'claim on this intent expired');
    }
    const lease = this.#claims.get(record.id);
    if (!lease || lease.holder !== principalKey(by) || !sameRef(record.holder, ref(by))) {
      throw new BoardError('not_held', 'principal does not hold a live claim on this intent');
    }
  }

  /** Read-only pre-gate check: `by` holds a live reason lock. Never reaps or journals. */
  #precheckReasonHolder(by: Principal): void {
    const lease = this.#reasonLock.get(this.missionId);
    if (!lease || lease.holder !== principalKey(by)) {
      throw new BoardError('reason_lock', 'principal does not hold the reason lock for this mission');
    }
  }

  /** Read-only pre-gate check: `by` holds a live claim on `record`. Never reaps or journals. */
  #precheckLiveClaim(record: IntentRecord, by: Principal): void {
    if (record.status === 'concluded') throw new BoardError('concluded', 'intent is finished');
    const lease = this.#claims.get(record.id);
    if (!lease || lease.holder !== principalKey(by) || !sameRef(record.holder, ref(by))) {
      throw new BoardError('not_held', 'principal does not hold a live claim on this intent');
    }
  }

  #sourcesFor(fromIds: readonly string[]): { nodeId: string; edge: 'spawns' | 'derived_from' }[] {
    return fromIds.map((nodeId) => {
      const node = this.#graph.getNode(nodeId);
      if (node?.kind === 'goal') return { nodeId, edge: 'spawns' as const };
      if (node?.kind === 'fact') return { nodeId, edge: 'derived_from' as const };
      throw new BoardError('illegal', 'an intent can only come from a goal or a fact');
    });
  }

  #checkHintTarget(about: string): void {
    const target = this.#graph.getNode(about);
    if (!target || target.kind === 'hint') throw new BoardError('illegal', 'hint target rejected');
  }

  #requireReasonHolder(by: Principal, code: BoardErrorCode = 'reason_lock'): void {
    const stale = this.#reasonLock.reap();
    for (const lease of stale) this.#commit({ type: 'reason_expired', by: this.#refFromKey(lease.holder) });
    if (stale.some((lease) => lease.holder === principalKey(by))) {
      throw new BoardError('expired', 'reason lock expired');
    }
    const lease = this.#reasonLock.get(this.missionId);
    if (!lease || lease.holder !== principalKey(by)) {
      throw new BoardError(code, 'principal does not hold the reason lock for this mission');
    }
  }

  #leaseOp<T>(fn: () => T): T {
    try {
      return fn();
    } catch (err) {
      if (err instanceof LeaseError) {
        if (err.code === 'expired') throw new BoardError('expired', 'lease expired');
        if (err.code === 'bad_input') throw new BoardError('bad_input', 'lease request malformed');
        throw new BoardError('not_held', 'principal does not hold this lease');
      }
      throw err;
    }
  }

  #nodeFor(event: BoardEvent): InvestigationNode {
    const node = 'nodeId' in event ? this.#graph.getNode(event.nodeId) : undefined;
    if (!node) throw new BoardError('not_found', 'node missing after write');
    return node;
  }

  #intentState(record: IntentRecord): IntentState {
    const lease = record.status === 'claimed' ? this.#claims.get(record.id) : undefined;
    if (record.status === 'claimed' && !lease) {
      // Claim lease went stale but has not been reaped yet: report it as open.
      return { id: record.id, target: record.target, tool: record.tool, status: 'open' };
    }
    const state: IntentState = { id: record.id, target: record.target, tool: record.tool, status: record.status };
    if (record.holder !== undefined) {
      state.worker = record.holder.id;
      state.workerKind = record.holder.kind;
    }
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

  #reasonState(lease: Lease): ReasonLockState {
    const holder = this.#refFromKey(lease.holder);
    return {
      holder: holder.id,
      holderKind: holder.kind,
      acquiredAt: new Date(lease.acquiredAt).toISOString(),
      lastHeartbeatAt: new Date(lease.lastHeartbeatAt).toISOString(),
      expiresAt: new Date(lease.expiresAt).toISOString(),
    };
  }
}
