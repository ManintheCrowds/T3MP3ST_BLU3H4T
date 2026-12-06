/**
 * Calls into the BoardContentGate with a deadline and a closed result check.
 *
 * Any way the gate can misbehave (throwing, hanging past the deadline, or
 * returning something outside the verdict schema) becomes one fixed
 * failure. The board then refuses the write or read: fail closed.
 */

import type { BoardView, BoardWriteVerdict, IntentState } from './content-gate.js';
import type { InvestigationAnchor, InvestigationEdge, InvestigationNode } from './types.js';

export const DEFAULT_CONTENT_GATE_TIMEOUT_MS = 2_000;

/** Thrown by callGate and the verdict checks. The board maps it to BoardError('content_gate_failed'). */
export class ContentGateFailure extends Error {
  constructor(readonly cause: 'threw' | 'timeout' | 'malformed') {
    super('content gate failed');
    this.name = 'ContentGateFailure';
  }
}

/**
 * Runs `fn` with a deadline. A throw or a timeout becomes ContentGateFailure.
 *
 * The deadline is a timer, and a timer cannot fire while a gate blocks the
 * event loop, so a gate that computes synchronously would otherwise finish
 * "in time" however long it took. The elapsed monotonic time is therefore
 * checked as well: an answer that arrives after the deadline is discarded.
 * That does not free the event loop (nothing in-process can); gates should
 * be asynchronous, and heavy scanning belongs in another process.
 */
export async function callGate<T>(fn: () => Promise<T>, timeoutMs: number): Promise<T> {
  const started = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new ContentGateFailure('timeout')), timeoutMs);
    timer.unref?.();
  });
  try {
    const call = (async () => {
      try {
        return await fn();
      } catch (err) {
        throw err instanceof ContentGateFailure ? err : new ContentGateFailure('threw');
      }
    })();
    const result = await Promise.race([call, deadline]);
    if (performance.now() - started > timeoutMs) throw new ContentGateFailure('timeout');
    return result;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;

/**
 * Copies gate output into plain data, reading every property exactly once.
 * A getter or Proxy that answers differently on a second read can then show
 * the checks one value and the board another. Only plain objects, plain
 * arrays and primitives are accepted, nested at most MAX_DEPTH deep (which
 * also refuses cycles); anything else is a malformed result.
 */
const MAX_DEPTH = 8;
function snapshotPlain(value: unknown, depth = 0): unknown {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'function' || typeof value === 'symbol' || typeof value === 'bigint') throw new ContentGateFailure('malformed');
    return value;
  }
  if (depth >= MAX_DEPTH) throw new ContentGateFailure('malformed');
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) throw new ContentGateFailure('malformed');
    const length = value.length;
    const copy: unknown[] = [];
    for (let i = 0; i < length; i++) copy.push(snapshotPlain(value[i], depth + 1));
    return copy;
  }
  if (Object.getPrototypeOf(value) !== Object.prototype) throw new ContentGateFailure('malformed');
  const copy: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(value)) {
    // A symbol key is never valid in a verdict or view; keeping it as a marker makes the key checks refuse it.
    if (typeof key === 'symbol') throw new ContentGateFailure('malformed');
    copy[key] = snapshotPlain((value as Record<string, unknown>)[key], depth + 1);
  }
  return copy;
}

const hasExactly = (value: Record<string, unknown>, keys: readonly string[]): boolean => {
  const own = Reflect.ownKeys(value);
  return own.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
};

/** Accepts exactly { action: 'allow', text: string } or { action: 'reject', reason: string }. */
export function checkWriteVerdict(raw: unknown): BoardWriteVerdict {
  const verdict = snapshotPlain(raw);
  if (isPlainObject(verdict)) {
    if (verdict.action === 'allow' && hasExactly(verdict, ['action', 'text']) && typeof verdict.text === 'string') {
      return { action: 'allow', text: verdict.text };
    }
    if (verdict.action === 'reject' && hasExactly(verdict, ['action', 'reason']) && typeof verdict.reason === 'string') {
      return { action: 'reject', reason: verdict.reason };
    }
  }
  throw new ContentGateFailure('malformed');
}

/** Accepts exactly { action: 'allow', view } (view checked separately) or { action: 'reject', reason: string }. */
export function checkReadVerdictShape(raw: unknown): { action: 'allow'; view: unknown } | { action: 'reject'; reason: string } {
  const verdict = snapshotPlain(raw);
  if (isPlainObject(verdict)) {
    if (verdict.action === 'allow' && hasExactly(verdict, ['action', 'view'])) {
      return { action: 'allow', view: verdict.view };
    }
    if (verdict.action === 'reject' && hasExactly(verdict, ['action', 'reason']) && typeof verdict.reason === 'string') {
      return { action: 'reject', reason: verdict.reason };
    }
  }
  throw new ContentGateFailure('malformed');
}

const VIEW_KEYS = ['missionId', 'generatedAt', 'contentGate', 'nodes', 'edges', 'anchors', 'intents', 'reason', 'omittedNodes'] as const;
const VIEW_REQUIRED = ['missionId', 'generatedAt', 'contentGate', 'nodes', 'edges', 'anchors', 'intents'] as const;
const NODE_KEYS = new Set(['id', 'kind', 'ref', 'origin', 'taint', 'label', 'creator', 'createdAt']);
const INTENT_KEYS = new Set(['id', 'target', 'tool', 'status', 'worker', 'workerKind', 'claimedAt', 'lastHeartbeatAt', 'expiresAt', 'concludedAt', 'tier', 'humanApproved']);
const REASON_KEYS = new Set(['holder', 'holderKind', 'acquiredAt', 'lastHeartbeatAt', 'expiresAt']);

const onlyKeys = (value: Record<string, unknown>, allowed: ReadonlySet<string>): boolean =>
  Reflect.ownKeys(value).every((key) => typeof key === 'string' && allowed.has(key));

function malformed(): never {
  throw new ContentGateFailure('malformed');
}

function plainArray(value: unknown): unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) malformed();
  return value;
}

/** Every own field in `candidate` equals the same field in `original`. */
function sameFields(candidate: Record<string, unknown>, original: object, skip: ReadonlySet<string> = new Set()): boolean {
  const source = original as Record<string, unknown>;
  return Object.keys(candidate).every((key) => skip.has(key) || (Object.hasOwn(source, key) && candidate[key] === source[key]));
}

/**
 * Checks a gate's read view against the snapshot it was given and rebuilds it
 * from the snapshot. The gate may only drop nodes, edges, anchors, intents or
 * the reason lock, and shorten node labels. It may not add ids, change any
 * other field, add keys, or lengthen text. The result is deep-frozen.
 */
export function checkReadView(original: BoardView, rawCandidate: unknown): BoardView {
  const candidate = snapshotPlain(rawCandidate);
  if (!isPlainObject(candidate)) malformed();
  if (!onlyKeys(candidate, new Set(VIEW_KEYS)) || !VIEW_REQUIRED.every((key) => Object.hasOwn(candidate, key))) malformed();
  if (candidate.missionId !== original.missionId || candidate.generatedAt !== original.generatedAt || candidate.contentGate !== original.contentGate) {
    malformed();
  }
  if (candidate.omittedNodes !== original.omittedNodes) malformed();

  const nodesById = new Map(original.nodes.map((node) => [node.id, node]));
  const seen = new Set<string>();
  const nodes: InvestigationNode[] = plainArray(candidate.nodes).map((raw) => {
    if (!isPlainObject(raw) || !onlyKeys(raw, NODE_KEYS) || typeof raw.id !== 'string') malformed();
    const base = nodesById.get(raw.id);
    if (!base || seen.has(raw.id)) malformed();
    seen.add(raw.id);
    if (!sameFields(raw, base, new Set(['label']))) malformed();
    const node: InvestigationNode = { ...base };
    if (Object.hasOwn(raw, 'label')) {
      if (typeof raw.label !== 'string' || base.label === undefined || raw.label.length > base.label.length) malformed();
      node.label = raw.label;
    } else {
      delete node.label;
    }
    return node;
  });

  const edgeKey = (e: { from: unknown; to: unknown; kind: unknown }) => JSON.stringify([e.from, e.to, e.kind]);
  const edgesByKey = new Map(original.edges.map((edge) => [edgeKey(edge), edge]));
  const edges: InvestigationEdge[] = plainArray(candidate.edges).map((raw) => {
    if (!isPlainObject(raw) || !hasExactly(raw, ['from', 'to', 'kind'])) malformed();
    const base = edgesByKey.get(edgeKey(raw as { from: unknown; to: unknown; kind: unknown }));
    if (!base) malformed();
    return { ...base };
  });

  const anchorKey = (a: { nodeId: unknown; assetId: unknown }) => JSON.stringify([a.nodeId, a.assetId]);
  const anchorsByKey = new Map(original.anchors.map((anchor) => [anchorKey(anchor), anchor]));
  const anchors: InvestigationAnchor[] = plainArray(candidate.anchors).map((raw) => {
    if (!isPlainObject(raw) || !hasExactly(raw, ['nodeId', 'assetId'])) malformed();
    const base = anchorsByKey.get(anchorKey(raw as { nodeId: unknown; assetId: unknown }));
    if (!base) malformed();
    return { ...base };
  });

  const intentsById = new Map(original.intents.map((intent) => [intent.id, intent]));
  const seenIntents = new Set<string>();
  const intents: IntentState[] = plainArray(candidate.intents).map((raw) => {
    if (!isPlainObject(raw) || !onlyKeys(raw, INTENT_KEYS) || typeof raw.id !== 'string') malformed();
    const base = intentsById.get(raw.id);
    if (!base || seenIntents.has(raw.id) || !sameFields(raw, base)) malformed();
    seenIntents.add(raw.id);
    return { ...base };
  });

  const view: BoardView = { missionId: original.missionId, generatedAt: original.generatedAt, contentGate: original.contentGate, nodes, edges, anchors, intents };
  if (original.omittedNodes !== undefined) view.omittedNodes = original.omittedNodes;
  if (Object.hasOwn(candidate, 'reason') && candidate.reason !== undefined) {
    const raw = candidate.reason;
    if (!original.reason || !isPlainObject(raw) || !onlyKeys(raw, REASON_KEYS) || !sameFields(raw, original.reason)) malformed();
    view.reason = { ...original.reason };
  }
  return deepFreeze(view);
}

export function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Reflect.ownKeys(value)) deepFreeze((value as Record<PropertyKey, unknown>)[key]);
  }
  return value;
}
