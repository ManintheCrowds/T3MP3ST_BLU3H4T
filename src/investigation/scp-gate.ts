/**
 * SCP board gate: the BoardContentGate the investigation board uses in production.
 *
 * Contract (one verdict table, for writes and reads):
 *
 *   engine tier              write (sink 'state')                    read (sink 'llm_context')
 *   clean / hostile_ux       ALLOW (secrets masked)                  keep node
 *   reversal                 NEUTRALIZE: sanitize, re-inspect to a   keep node only if it re-inspects
 *                            fixed point; allow if it never reaches  below injection
 *                            injection. A mask-class rule that is still
 *                            firing on text sanitising cannot change
 *                            (the masker missed it) is a BLOCK, never a
 *                            verbatim store.
 *   injection                BLOCK (quarantine hash + codes only)    drop node (and its edges)
 *   anything else            BLOCK                                   reject the read
 *   (error, timeout, budget exhausted, unknown or malformed tier,
 *    sanitized-to-empty, quota, over cap, degraded engine on reads)
 *
 * Reads also scan the serialized composite of the view in render order, so an
 * instruction split across several individually clean nodes is found; the
 * smallest window of nodes that carries it is dropped. If the composite still
 * hits after that, the read is refused.
 *
 * The gate never returns payload bytes in a reason, an event or the
 * quarantine: only fixed codes, keyed hashes and lengths.
 */

import { createHmac, randomBytes } from 'node:crypto';
import {
  BOARD_SCANNER_ENGINE_ID,
  BOARD_SCANNER_POLICY_VERSION,
  MASK_EXPECTED_RULES,
  maskSecrets,
  sanitizeText,
  scanText,
  type ScanResult,
  type ScanTier,
} from '../governance/board-scanner.js';
import { canonicalizeTarget } from '../governance/scope-match.js';
import { defangExternalUrls } from './url-defang.js';
import type { SCPClient } from '../governance/scp-client.js';
import { EDGE_KINDS, INTENT_STATUS, NODE_KINDS, NODE_ORIGINS, NODE_TAINTS, PRINCIPAL_KINDS } from './content-gate.js';
import type { BoardContentGate, BoardRead, BoardReadVerdict, BoardView, BoardWrite, BoardWriteVerdict, IntentState } from './content-gate.js';

// ---------------------------------------------------------------------------
// Engines
// ---------------------------------------------------------------------------

export interface BoardScanEngine {
  readonly id: string;
  readonly policyVersion: string;
  /** A degraded engine (e.g. the TS SCPClient inline subset) may gate writes but never llm_context reads. */
  readonly degraded: boolean;
  scan(text: string, deadline: number): ScanResult | Promise<ScanResult>;
}

/** The default engine: the bounded board scanner, differential-tested against Python SCP. */
export const boardScannerEngine: BoardScanEngine = Object.freeze({
  id: BOARD_SCANNER_ENGINE_ID,
  policyVersion: BOARD_SCANNER_POLICY_VERSION,
  degraded: false,
  scan: (text: string, deadline: number) => scanText(text, { deadline }),
});

/**
 * Wraps a TS SCPClient. Its engine is the inline subset, so it is flagged
 * degraded: writes may use it, prompt-bound reads are refused. A disabled
 * client is refused at construction.
 */
export function scpClientEngine(client: SCPClient): BoardScanEngine {
  if (!client || typeof client.inspectContent !== 'function') throw new BoardGateConfigError('engine_missing');
  if (!client.isEnabled()) throw new BoardGateConfigError('engine_disabled');
  return Object.freeze({
    id: 'scp-client-inline',
    policyVersion: 'scp-client-inline/1',
    degraded: true,
    async scan(text: string) {
      if (!client.isEnabled()) throw new BoardGateConfigError('engine_disabled');
      const r = await client.inspectContent(text, 'board');
      return { tier: r.tier, rules: r.findings.map((f) => f.category), budgetExhausted: false, encodedSecret: false };
    },
  });
}

/**
 * Copies an engine result before anything is checked: each property is read
 * exactly once, into a local, and every later decision uses the copy. A getter
 * (or Proxy) that answers differently on a second read therefore cannot pass
 * validation with one value and be used with another (Auditor L2). Anything
 * malformed, or a result whose property access throws, is a fixed rejection.
 */
function snapshotScanResult(result: unknown): ScanResult {
  let tier: unknown;
  let rules: unknown;
  let budgetExhausted: unknown;
  let encodedSecret: unknown;
  try {
    if (!result || typeof result !== 'object') throw new GateRejection('engine_malformed');
    const r = result as Record<string, unknown>;
    tier = r.tier;
    rules = r.rules;
    budgetExhausted = r.budgetExhausted;
    encodedSecret = r.encodedSecret;
  } catch {
    throw new GateRejection('engine_malformed');
  }
  if (typeof tier !== 'string' || !KNOWN_TIERS.has(tier) || !Array.isArray(rules) || typeof budgetExhausted !== 'boolean') {
    throw new GateRejection('engine_malformed');
  }
  const codes: string[] = [];
  try {
    const length = Math.min(rules.length, MAX_RULE_CODES);
    for (let i = 0; i < length; i += 1) {
      const code: unknown = rules[i];
      if (typeof code === 'string' && /^[a-z0-9_]{1,40}$/.test(code)) codes.push(code);
    }
  } catch {
    throw new GateRejection('engine_malformed');
  }
  return { tier: tier as ScanTier, rules: codes, budgetExhausted, encodedSecret: encodedSecret === true };
}

export class BoardGateConfigError extends Error {
  constructor(readonly code: 'engine_missing' | 'engine_disabled' | 'bad_option') {
    super(`board gate misconfigured: ${code}`);
    this.name = 'BoardGateConfigError';
  }
}

// ---------------------------------------------------------------------------
// Options, events, quarantine
// ---------------------------------------------------------------------------

export const BOARD_GATE_HARD_TIMEOUT_MS = 2_000;
export const DEFAULT_GATE_MAX_TEXT = 8_192;

/** Rule code added to a write's rules when URL policy (c) defanged at least one external URL in it. */
export const URL_DEFANGED_RULE = 'url_defanged';
/** Longest stretch of synchronous scanning before the gate yields to the event loop. */
const SLICE_MS = 10;
/** An engine may report at most this many rule codes; the rest are ignored. */
const MAX_RULE_CODES = 64;

export interface ScpBoardGateOptions {
  engine?: BoardScanEngine;
  /** Per-call budget. Capped at the 2 s hard bound; lower values are allowed. */
  timeoutMs?: number;
  /** Per-string cap, checked before any scan. */
  maxTextChars?: number;
  /** Read budget: node count and total free-text characters in one view. */
  maxViewNodes?: number;
  maxViewChars?: number;
  /** Writes per author per rolling minute. Operator kinds (goal, hint) use their own lane. */
  writesPerAuthorPerMinute?: number;
  operatorWritesPerMinute?: number;
  /** Concurrent worker-lane writes in flight; more are refused (the operator lane is never queued behind them). */
  maxInFlightWrites?: number;
  quarantineCapacity?: number;
  clock?: () => number;
  /** Telemetry sink. Receives codes, keyed hashes and lengths only. */
  onEvent?: (event: BoardGateEvent) => void;
  /** Optional semantic judge. When `required`, an unreachable or failing judge is a block (FC07). */
  judge?: { required: boolean; check(text: string): Promise<{ suspicious: boolean }> };
}

export type BoardGateReason =
  | 'blocked'
  | 'bad_request'
  | 'bad_field'
  | 'too_long'
  | 'empty'
  | 'invalid_text'
  | 'quota'
  | 'busy'
  | 'timeout'
  | 'engine_error'
  | 'engine_malformed'
  | 'budget_exhausted'
  | 'no_fixed_point'
  | 'judge_failed'
  | 'degraded_engine'
  | 'view_over_budget'
  | 'composite_unresolved'
  | 'gate_error';

export interface BoardGateEvent {
  /**
   * `write_neutralized`: the stored text differs from the input (masked or sanitised) and no
   * unsanitisable reversal remainder was left in it.
   * `write_allowed_unsanitised` (Round 8/9): the scanner tiered the (possibly already-masked) text
   * `reversal` and the sanitiser could not change that remainder, so some of what is stored is as
   * written (hashes, hex/base64 examples, mixed-script hosts, prose). Preferred over
   * `write_neutralized` when both apply (a secret was masked AND a blob remains). `rules` names why.
   */
  type: 'write_allowed' | 'write_neutralized' | 'write_allowed_unsanitised' | 'write_blocked' | 'read_allowed' | 'read_filtered' | 'read_rejected';
  sink: 'state' | 'llm_context';
  reason?: BoardGateReason;
  kind?: string;
  /** Keyed (per-gate random key) HMAC prefix of the content; never a plain hash. */
  contentHash?: string;
  length?: number;
  rules?: string[];
  droppedNodes?: number;
  latencyMs: number;
}

export interface QuarantineEntry {
  at: number;
  sink: 'state' | 'llm_context';
  kind?: string;
  reason: BoardGateReason;
  contentHash: string;
  authorHash: string;
  length: number;
  rules: string[];
}

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const TOOL_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
/** Host, IP, CIDR, wildcard host or host/path. No userinfo, whitespace, controls or quotes. */
// `target` is validated by the shared scope parser (#9 r3): it refuses ./..
// segments, %2e/%2f/%5c/%00 and non-http(s) schemes, and drops the old
// permissive %/*/[]/ characters (Auditor N3 / TW N1). Other fields keep a grammar.
const WRITE_FIELDS: Record<string, RegExp> = { tool: TOOL_RE };
const ASSET_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SAFE_TIERS: ReadonlySet<ScanTier> = new Set(['clean', 'hostile_ux']);
const KNOWN_TIERS: ReadonlySet<string> = new Set(['clean', 'hostile_ux', 'reversal', 'injection']);
const MAX_ROUNDS = 4;

class GateRejection extends Error {
  constructor(
    readonly reason: BoardGateReason,
    readonly rules: string[] = [],
  ) {
    super(reason);
  }
}

function hasLoneSurrogate(text: string): boolean {
  return /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(text);
}

function deepFreeze<T>(value: T): T {
  if (value && typeof value === 'object') {
    Object.freeze(value);
    for (const v of Object.values(value as Record<string, unknown>)) deepFreeze(v);
  }
  return value;
}

/** A read segment: one node's free text (label or ref, plus intent target/tool) in render order. */
interface Segment {
  nodeId: string;
  /** Flowing free text that joins across nodes in render order (label, ref). */
  text: string;
  /** Per-node leaves scanned only on their own node, never in the cross-node composite (creator, intent target/tool/worker, asset ids, orphan/reason). */
  extra: string;
}

export class ScpBoardGate implements BoardContentGate {
  readonly engine: BoardScanEngine;
  private readonly timeoutMs: number;
  private sliceStart = Date.now();
  private readonly maxText: number;
  private readonly maxViewNodes: number;
  private readonly maxViewChars: number;
  private readonly perAuthor: number;
  private readonly perOperator: number;
  private readonly maxInFlight: number;
  private readonly quarantineCap: number;
  private readonly clock: () => number;
  private readonly onEvent?: (event: BoardGateEvent) => void;
  private readonly judge?: ScpBoardGateOptions['judge'];
  private readonly key = randomBytes(32);
  private readonly windows = new Map<string, number[]>();
  private readonly cache = new Map<string, ScanResult>();
  private readonly held: QuarantineEntry[] = [];
  private inFlight = 0;
  private cacheHits = 0;
  private cacheMisses = 0;

  constructor(options: ScpBoardGateOptions = {}) {
    const engine = options.engine ?? boardScannerEngine;
    if (!engine || typeof engine.scan !== 'function') throw new BoardGateConfigError('engine_missing');
    this.engine = engine;
    const timeout = options.timeoutMs ?? BOARD_GATE_HARD_TIMEOUT_MS;
    if (!(timeout > 0)) throw new BoardGateConfigError('bad_option');
    this.timeoutMs = Math.min(timeout, BOARD_GATE_HARD_TIMEOUT_MS);
    this.maxText = options.maxTextChars ?? DEFAULT_GATE_MAX_TEXT;
    this.maxViewNodes = options.maxViewNodes ?? 2_000;
    this.maxViewChars = options.maxViewChars ?? 512_000;
    this.perAuthor = options.writesPerAuthorPerMinute ?? 600;
    this.perOperator = options.operatorWritesPerMinute ?? 120;
    this.maxInFlight = options.maxInFlightWrites ?? 64;
    this.quarantineCap = options.quarantineCapacity ?? 1_000;
    this.clock = options.clock ?? Date.now;
    this.onEvent = options.onEvent;
    this.judge = options.judge;
  }

  // -------------------------------------------------------------------------
  // Writes
  // -------------------------------------------------------------------------

  async inspectWrite(write: BoardWrite): Promise<BoardWriteVerdict> {
    const started = this.clock();
    const deadline = Date.now() + this.timeoutMs;
    // Snapshot first: read each field once, from a plain copy.
    let snap: { kind: string; author: string; text: string; fields: Record<string, string> };
    try {
      snap = this.snapshotWrite(write);
    } catch (err) {
      return this.rejectWrite(err, undefined, started);
    }
    const operatorLane = snap.kind === 'hint' || snap.kind === 'goal';
    try {
      this.takeQuota(snap.author, operatorLane);
    } catch (err) {
      return this.rejectWrite(err, snap, started);
    }
    if (!operatorLane && this.inFlight >= this.maxInFlight) return this.rejectWrite(new GateRejection('busy'), snap, started);
    if (!operatorLane) this.inFlight += 1;
    try {
      const text = await this.withTimeout(this.screenString(snap.text, 'state', deadline, true), deadline);
      for (const [name, value] of Object.entries(snap.fields)) {
        // Structured fields must pass unchanged: a gate cannot rewrite a target or tool.
        const screened = await this.withTimeout(this.screenString(value, 'state', deadline, false), deadline);
        if (screened.text !== value) throw new GateRejection('bad_field', [name]);
      }
      this.emit({ type: text.unsanitised ? 'write_allowed_unsanitised' : text.neutralized ? 'write_neutralized' : 'write_allowed', sink: 'state', kind: snap.kind, contentHash: this.hash(snap.text), length: snap.text.length, rules: text.rules, latencyMs: this.clock() - started });
      return { action: 'allow', text: text.text };
    } catch (err) {
      return this.rejectWrite(err, snap, started);
    } finally {
      if (!operatorLane) this.inFlight -= 1;
    }
  }

  private snapshotWrite(write: BoardWrite): { kind: string; author: string; text: string; fields: Record<string, string> } {
    if (!write || typeof write !== 'object') throw new GateRejection('bad_request');
    const copy = { sink: write.sink, missionId: write.missionId, kind: write.kind, author: write.author, text: write.text, fields: write.fields };
    if (copy.sink !== 'state') throw new GateRejection('bad_request');
    for (const id of [copy.missionId, copy.author]) {
      if (typeof id !== 'string' || !ID_RE.test(id)) throw new GateRejection('bad_field');
    }
    if (typeof copy.kind !== 'string' || !/^[a-z_]{1,32}$/.test(copy.kind)) throw new GateRejection('bad_field');
    if (typeof copy.text !== 'string') throw new GateRejection('bad_request');
    const fields: Record<string, string> = {};
    if (copy.fields !== undefined) {
      if (copy.fields === null || typeof copy.fields !== 'object') throw new GateRejection('bad_field');
      for (const [name, value] of Object.entries({ ...copy.fields })) {
        if (typeof value !== 'string') throw new GateRejection('bad_field', [name]);
        if (name === 'target') {
          const canon = canonicalizeTarget(value);
          if (!canon) throw new GateRejection('bad_field', [name]);
          fields[name] = canon.canonical; // validated + canonicalized (board stores canonical host, #9 r3)
          continue;
        }
        const grammar = WRITE_FIELDS[name];
        if (!grammar || !grammar.test(value)) throw new GateRejection('bad_field', [name]);
        fields[name] = value;
      }
    }
    return { kind: copy.kind, author: copy.author, text: copy.text, fields };
  }

  /**
   * Runs one string through the verdict table. `mask` applies secret masking
   * (free text only). Returns the text to store, or throws a GateRejection.
   */
  private async screenString(raw: string, sink: 'state' | 'llm_context', deadline: number, mask: boolean): Promise<{ text: string; neutralized: boolean; unsanitised: boolean; rules: string[] }> {
    const screened = await this.screenCore(raw, sink, deadline, mask);
    if (!mask) return screened;
    // URL policy (c): free text that is about to be stored has every external URL defanged
    // (url-defang.ts). The verdict above was reached on the undefanged text, so nothing the scanner
    // blocks today is let through by defanging. The defanged text is scanned once more so the bytes
    // that are stored have been scanned too; it can only be refused here, never relaxed.
    const defanged = defangExternalUrls(screened.text);
    if (defanged.count === 0) return screened;
    const again = await this.scan(defanged.text, sink, deadline);
    const rules = [...new Set([...screened.rules, ...again.rules, URL_DEFANGED_RULE])];
    if (again.budgetExhausted) throw new GateRejection('budget_exhausted', rules);
    if (again.tier === 'injection') throw new GateRejection('blocked', rules);
    return { text: defanged.text, neutralized: true, unsanitised: screened.unsanitised, rules };
  }

  private async screenCore(raw: string, sink: 'state' | 'llm_context', deadline: number, mask: boolean): Promise<{ text: string; neutralized: boolean; unsanitised: boolean; rules: string[] }> {
    if (raw.trim() === '') throw new GateRejection('empty');
    if (raw.length > this.maxText) throw new GateRejection('too_long');
    if (raw.includes('\u0000') || hasLoneSurrogate(raw)) throw new GateRejection('invalid_text');
    let text = mask ? maskSecrets(raw).text : raw;
    let neutralized = text !== raw;
    const rules = new Set<string>();
    for (let round = 0; round < MAX_ROUNDS; round += 1) {
      const result = await this.scan(text, sink, deadline);
      for (const r of result.rules) rules.add(r);
      if (result.budgetExhausted) throw new GateRejection('budget_exhausted', [...rules]);
      if (result.tier === 'injection') throw new GateRejection('blocked', [...rules]);
      if (SAFE_TIERS.has(result.tier)) {
        await this.runJudge(text);
        return { text, neutralized, unsanitised: false, rules: [...rules] };
      }
      // reversal: sanitize and inspect again until nothing changes.
      const sanitized = sanitizeText(text);
      if (sanitized.trim() === '') throw new GateRejection('blocked', [...rules, 'sanitized_empty']);
      if (sanitized === text) {
        // A rule that promises a rewrite (a mask-class rule) is still firing and nothing changed the
        // text: the masker missed it. Never store it verbatim under a "neutralised" label.
        if (result.rules.some((r) => MASK_EXPECTED_RULES.has(r))) throw new GateRejection('blocked', [...rules, 'reversal_not_neutralized']);
        await this.runJudge(text);
        // `neutralized` stays what it says (the stored text differs from the input). A reversal-tier
        // remainder the sanitiser cannot change is reported as `unsanitised` even if a secret was also
        // masked (TW r7 SHOULD-1 / TW r8 LOW-1 / Auditor r8 L1). The write path prefers that label.
        return { text, neutralized, unsanitised: true, rules: [...rules] };
      }
      text = sanitized;
      neutralized = true;
    }
    throw new GateRejection('no_fixed_point', [...rules]);
  }

  private async runJudge(text: string): Promise<void> {
    if (!this.judge) return;
    try {
      const verdict = await this.judge.check(text);
      if (verdict?.suspicious === true) throw new GateRejection('blocked', ['judge']);
      if (typeof verdict?.suspicious !== 'boolean' && this.judge.required) throw new GateRejection('judge_failed');
    } catch (err) {
      if (err instanceof GateRejection) throw err;
      if (this.judge.required) throw new GateRejection('judge_failed');
    }
  }

  /** Yields to the event loop when the current slice of synchronous work has run past SLICE_MS. */
  private async yieldIfDue(): Promise<void> {
    if (Date.now() - this.sliceStart < SLICE_MS) return;
    await new Promise<void>((resolve) => setImmediate(resolve));
    this.sliceStart = Date.now();
  }

  /** Engine call with closed-set validation and a full-bytes cache key (bytes, sink, engine, policy). */
  private async scan(text: string, sink: 'state' | 'llm_context', deadline: number): Promise<ScanResult> {
    const key = `${sink}|${this.engine.id}|${this.engine.policyVersion}|${this.hash(text, 64)}`;
    // Cooperative interrupt: a running gate call stops starting scans once its
    // deadline has passed, and gives the event loop a turn between scans so
    // timers (the hard timeout, lease heartbeats) can fire during a long read.
    if (Date.now() >= deadline) throw new GateRejection('timeout');
    await this.yieldIfDue();
    if (Date.now() >= deadline) throw new GateRejection('timeout');
    const cached = this.cache.get(key);
    if (cached) {
      this.cacheHits += 1;
      return cached;
    }
    this.cacheMisses += 1;
    let result: ScanResult;
    try {
      result = await this.engine.scan(text, deadline);
    } catch {
      throw new GateRejection('engine_error');
    }
    // An engine that overran the deadline (or stopped at it) never yields a verdict.
    if (Date.now() > deadline) throw new GateRejection('timeout');
    const clean = snapshotScanResult(result);
    if (this.cache.size >= 8_192) this.cache.delete(this.cache.keys().next().value as string);
    this.cache.set(key, clean);
    return clean;
  }

  private takeQuota(author: string, operatorLane: boolean): void {
    const now = this.clock();
    const key = `${operatorLane ? 'op' : 'w'}|${author}`;
    const limit = operatorLane ? this.perOperator : this.perAuthor;
    const recent = (this.windows.get(key) ?? []).filter((t) => now - t < 60_000);
    if (recent.length >= limit) {
      this.windows.set(key, recent);
      throw new GateRejection('quota');
    }
    recent.push(now);
    this.windows.set(key, recent);
  }

  private rejectWrite(err: unknown, snap: { kind: string; author: string; text: string } | undefined, started: number): BoardWriteVerdict {
    const rejection = err instanceof GateRejection ? err : new GateRejection('gate_error');
    const text = typeof snap?.text === 'string' ? snap.text : '';
    const contentHash = this.hash(text);
    if (rejection.reason === 'blocked' || rejection.reason === 'budget_exhausted' || rejection.reason === 'no_fixed_point') {
      this.quarantine({ at: this.clock(), sink: 'state', kind: snap?.kind, reason: rejection.reason, contentHash, authorHash: this.hash(snap?.author ?? ''), length: text.length, rules: rejection.rules });
    }
    this.emit({ type: 'write_blocked', sink: 'state', reason: rejection.reason, kind: snap?.kind, contentHash, length: text.length, rules: rejection.rules, latencyMs: this.clock() - started });
    return { action: 'reject', reason: `scp_${rejection.reason}:${contentHash}` };
  }

  // -------------------------------------------------------------------------
  // Reads
  // -------------------------------------------------------------------------

  async inspectRead(read: BoardRead): Promise<BoardReadVerdict> {
    const started = this.clock();
    const deadline = Date.now() + this.timeoutMs;
    try {
      return await this.withTimeout(this.readInner(read, started, deadline), deadline);
    } catch (err) {
      const rejection = err instanceof GateRejection ? err : new GateRejection('gate_error');
      this.emit({ type: 'read_rejected', sink: 'llm_context', reason: rejection.reason, latencyMs: this.clock() - started });
      return { action: 'reject', reason: `scp_${rejection.reason}` };
    }
  }

  private async readInner(read: BoardRead, started: number, deadline: number): Promise<BoardReadVerdict> {
    if (!read || typeof read !== 'object' || read.sink !== 'llm_context') throw new GateRejection('bad_request');
    if (this.engine.degraded) throw new GateRejection('degraded_engine');
    const view = read.view;
    if (!view || typeof view !== 'object' || view.missionId !== read.missionId || !Array.isArray(view.nodes) || !Array.isArray(view.edges) || !Array.isArray(view.anchors) || !Array.isArray(view.intents)) {
      throw new GateRejection('bad_request');
    }
    const copy: BoardView = structuredClone(view);
    if (copy.nodes.length > this.maxViewNodes) throw new GateRejection('view_over_budget');
    this.validateViewShape(copy);
    const segments = this.segmentsOf(copy);
    const total = segments.reduce((n, s) => n + s.text.length + s.extra.length + 1, 0);
    if (total > this.maxViewChars) throw new GateRejection('view_over_budget');

    const drop = new Set<string>();
    // 1. Every node alone (cached; already gated at write, but replayed or older content is re-checked).
    //    Scans the flowing text and the per-node extra leaves (creator, intent
    //    target/tool/worker, asset ids) together, so a hostile value in any of
    //    them drops the node (TW M3 / Auditor M2).
    for (const seg of segments) {
      const local = seg.extra === '' ? seg.text : `${seg.text}\n${seg.extra}`;
      if (local.length > this.maxText * 2) {
        drop.add(seg.nodeId);
        continue;
      }
      const r = await this.scan(local, 'llm_context', deadline);
      if (r.tier === 'injection' || r.budgetExhausted) drop.add(seg.nodeId);
    }
    // 2. The composite, in render order, with windowed localization.
    let kept = segments.filter((s) => !drop.has(s.nodeId));
    if (await this.compositeHits(kept, deadline)) {
      for (const id of await this.localize(kept, deadline)) drop.add(id);
      kept = segments.filter((s) => !drop.has(s.nodeId));
      if (await this.compositeHits(kept, deadline)) throw new GateRejection('composite_unresolved');
    }
    if (drop.has('__global__')) throw new GateRejection('composite_unresolved');
    const out = drop.size === 0 ? copy : this.without(copy, drop);
    this.emit({ type: drop.size === 0 ? 'read_allowed' : 'read_filtered', sink: 'llm_context', droppedNodes: drop.size, latencyMs: this.clock() - started });
    for (const id of drop) {
      this.quarantine({ at: this.clock(), sink: 'llm_context', reason: 'blocked', contentHash: this.hash(segments.filter((s) => s.nodeId === id).map((s) => s.text).join('\n')), authorHash: this.hash(read.reader ?? ''), length: 0, rules: ['read_drop'] });
    }
    return { action: 'allow', view: deepFreeze(out) };
  }

  /**
   * Validates the view shape (ids and closed enums) and rejects a forged or
   * replayed view before scanning. Every id must match the identity grammar
   * and every enum must be in its closed set (TW M3 / Auditor M2).
   */
  private validateViewShape(view: BoardView): void {
    const badId = (v: unknown): boolean => typeof v !== 'string' || !ID_RE.test(v);
    for (const node of view.nodes) {
      if (badId(node.id) || !NODE_KINDS.has(node.kind)) throw new GateRejection('bad_field');
      if (node.origin !== undefined && !NODE_ORIGINS.has(node.origin)) throw new GateRejection('bad_field');
      if (node.taint !== undefined && !NODE_TAINTS.has(node.taint)) throw new GateRejection('bad_field');
    }
    for (const e of view.edges) {
      if (badId(e.from) || badId(e.to) || !EDGE_KINDS.has(e.kind)) throw new GateRejection('bad_field');
    }
    for (const a of view.anchors) {
      if (badId(a.nodeId) || typeof a.assetId !== 'string' || !ASSET_RE.test(a.assetId)) throw new GateRejection('bad_field');
    }
    for (const i of view.intents) {
      if (badId(i.id) || !INTENT_STATUS.has(i.status)) throw new GateRejection('bad_field');
      if (i.workerKind !== undefined && !PRINCIPAL_KINDS.has(i.workerKind)) throw new GateRejection('bad_field');
    }
    if (view.reason && (typeof view.reason.holder !== 'string' || !PRINCIPAL_KINDS.has(view.reason.holder as never) && !ID_RE.test(view.reason.holder))) {
      throw new GateRejection('bad_field');
    }
  }

  /**
   * One segment per node, carrying EVERY free-text leaf that any read or
   * export (JSON or Mermaid) can emit for that node: label, ref, creator,
   * the node's intent target/tool/worker, and anchor asset ids. A hostile
   * value in any of these drops the node and its dependents (TW M3 /
   * Auditor M2; kills S30/S31). Free text tied to no node (orphan intents,
   * the reason lock holder) goes in a synthetic global segment that, if it
   * hits, fails the whole read.
   */
  private segmentsOf(view: BoardView): Segment[] {
    const nodeIds = new Set(view.nodes.map((n) => n.id));
    const intentsByNode = new Map<string, IntentState>();
    const orphan: string[] = [];
    for (const intent of view.intents) {
      if (nodeIds.has(intent.id)) intentsByNode.set(intent.id, intent);
      else orphan.push(`${String(intent.target)}\n${String(intent.tool)}\n${String(intent.worker ?? '')}`);
    }
    const anchorsByNode = new Map<string, string[]>();
    for (const a of view.anchors) {
      if (nodeIds.has(a.nodeId)) (anchorsByNode.get(a.nodeId) ?? anchorsByNode.set(a.nodeId, []).get(a.nodeId)!).push(a.assetId);
    }
    const segments: Segment[] = [];
    for (const node of view.nodes) {
      const composite: string[] = [];
      for (const value of [node.label, node.ref]) if (typeof value === 'string' && value !== '') composite.push(value);
      const extra: string[] = [];
      if (typeof node.creator === 'string' && node.creator !== '') extra.push(node.creator);
      const intent = intentsByNode.get(node.id);
      if (intent) extra.push(String(intent.target), String(intent.tool), String(intent.worker ?? ''));
      for (const assetId of anchorsByNode.get(node.id) ?? []) extra.push(String(assetId));
      if (composite.length > 0 || extra.length > 0) segments.push({ nodeId: node.id, text: composite.join('\n'), extra: extra.join('\n') });
    }
    if (view.reason) orphan.push(String(view.reason.holder));
    const globalText = orphan.filter((t) => t.trim() !== '').join('\n');
    if (globalText !== '') segments.push({ nodeId: '__global__', text: '', extra: globalText });
    return segments;
  }

  /** Scans the composite in overlapping chunks so the cost stays linear. */
  private async compositeHits(segments: Segment[], deadline: number): Promise<boolean> {
    const CHUNK = 16_000;
    let start = 0;
    while (start < segments.length) {
      let end = start;
      let size = 0;
      while (end < segments.length && (size === 0 || size + segments[end].text.length <= CHUNK)) {
        size += segments[end].text.length + 1;
        end += 1;
      }
      const joined = segments.slice(start, end).map((s) => s.text).join('\n');
      if (joined.length > 0) {
        const r = await this.scan(joined.slice(0, this.maxText * 4), 'llm_context', deadline);
        if (r.tier === 'injection' || r.budgetExhausted) return true;
        if (joined.length > this.maxText * 4) {
          const r2 = await this.scan(joined.slice(-this.maxText * 4), 'llm_context', deadline);
          if (r2.tier === 'injection' || r2.budgetExhausted) return true;
        }
      }
      if (end >= segments.length) break;
      // Overlap: restart a few segments back so a split across the chunk edge is seen.
      start = Math.max(start + 1, end - 8);
    }
    return false;
  }

  /** Finds the minimal trailing windows of up to 16 nodes whose join hits. */
  private async localize(segments: Segment[], deadline: number): Promise<string[]> {
    const WINDOW = 16;
    const found: string[] = [];
    let floor = 0;
    for (let end = 0; end < segments.length; end += 1) {
      const from = Math.max(floor, end - WINDOW + 1);
      const joined = segments.slice(from, end + 1).map((s) => s.text).join('\n');
      const r = await this.scan(joined, 'llm_context', deadline);
      if (r.tier !== 'injection' && !r.budgetExhausted) continue;
      let start = end;
      for (; start >= from; start -= 1) {
        const part = segments.slice(start, end + 1).map((s) => s.text).join('\n');
        const p = await this.scan(part, 'llm_context', deadline);
        if (p.tier === 'injection' || p.budgetExhausted) break;
      }
      for (let i = Math.max(start, from); i <= end; i += 1) found.push(segments[i].nodeId);
      floor = end + 1;
    }
    return found;
  }

  private without(view: BoardView, drop: Set<string>): BoardView {
    return {
      ...view,
      nodes: view.nodes.filter((n) => !drop.has(n.id)),
      edges: view.edges.filter((e) => !drop.has(e.from) && !drop.has(e.to)),
      anchors: view.anchors.filter((a) => !drop.has(a.nodeId)),
      intents: view.intents.filter((i) => !drop.has(i.id)),
    };
  }

  // -------------------------------------------------------------------------
  // Shared
  // -------------------------------------------------------------------------

  /** Copies of the quarantine (codes, keyed hashes, lengths; never content). */
  quarantined(): QuarantineEntry[] {
    return this.held.map((e) => ({ ...e, rules: [...e.rules] }));
  }

  stats(): { cacheHits: number; cacheMisses: number; quarantined: number } {
    return { cacheHits: this.cacheHits, cacheMisses: this.cacheMisses, quarantined: this.held.length };
  }

  private quarantine(entry: QuarantineEntry): void {
    try {
      this.held.push(entry);
      if (this.held.length > this.quarantineCap) this.held.splice(0, this.held.length - this.quarantineCap);
    } catch {
      // A failed quarantine write never turns a block into an allow (FC15).
    }
  }

  private emit(event: BoardGateEvent): void {
    if (!this.onEvent) return;
    try {
      this.onEvent(event);
    } catch {
      // Telemetry must not change a verdict.
    }
  }

  private hash(text: string, length = 16): string {
    return createHmac('sha256', this.key).update(text).digest('hex').slice(0, length);
  }

  private withTimeout<T>(work: Promise<T>, deadline: number): Promise<T> {
    const remaining = Math.max(0, deadline - Date.now());
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new GateRejection('timeout')), remaining);
    });
    return Promise.race([work, timeout]).finally(() => clearTimeout(timer));
  }
}

/** Builds the production gate. There is no disabled mode. */
export function createScpBoardGate(options: ScpBoardGateOptions = {}): ScpBoardGate {
  return new ScpBoardGate(options);
}
