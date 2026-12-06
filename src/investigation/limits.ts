/**
 * Size, rate and render limits for the investigation board.
 *
 * Without them one worker could fill the board (and every prompt built
 * from it) with nodes, or crowd the human goals and hints out of a
 * reader's context window.
 */

import type { BoardView } from './content-gate.js';
import type { InvestigationNode } from './types.js';

export interface BoardLimits {
  /** Most nodes the board will hold. Default 5000. */
  maxNodes: number;
  /** Most UTF-8 bytes of node text the board will hold. Default 4 MiB. */
  maxTextBytes: number;
  /** Most writes one principal may make per window. Default 120. */
  writesPerWindow: number;
  /** Rate window in ms. Default 60 000. */
  windowMs: number;
  /** Most journal events the board will write (capped by the store's own limit). Default 100 000. */
  maxEvents: number;
  /**
   * Journal events kept back for human principals and system housekeeping:
   * worker events are refused this far below maxEvents. Default 1000, and at
   * most half of the cap in force.
   */
  humanEventReserve: number;
  /**
   * Nodes kept back for human principals: worker nodes are refused this far
   * below maxNodes. Default 500, and at most half of maxNodes.
   */
  humanNodeReserve: number;
}

export interface ReadBudget {
  /** Most nodes in one read view. Default 500. */
  maxNodes: number;
  /** Of those, slots kept for trusted (human-originated) nodes first. Default 100. */
  trustedSlots: number;
}

export const DEFAULT_BOARD_LIMITS: Readonly<BoardLimits> = Object.freeze({ maxNodes: 5_000, maxTextBytes: 4 * 1024 * 1024, writesPerWindow: 120, windowMs: 60_000, maxEvents: 100_000, humanEventReserve: 1_000, humanNodeReserve: 500 });
export const DEFAULT_READ_BUDGET: Readonly<ReadBudget> = Object.freeze({ maxNodes: 500, trustedSlots: 100 });

const positiveInt = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) > 0;

const nonNegativeInt = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

export function resolveLimits(input: Partial<BoardLimits> | undefined): Readonly<BoardLimits> {
  const limits = { ...DEFAULT_BOARD_LIMITS, ...input };
  if (
    !positiveInt(limits.maxNodes) ||
    !positiveInt(limits.maxTextBytes) ||
    !positiveInt(limits.writesPerWindow) ||
    !positiveInt(limits.windowMs) ||
    !positiveInt(limits.maxEvents) ||
    !nonNegativeInt(limits.humanEventReserve) ||
    !nonNegativeInt(limits.humanNodeReserve)
  ) {
    throw new RangeError('board limits must be positive integers');
  }
  return Object.freeze(limits);
}

/** The reserve actually in force under `cap`: the configured one, but never more than half of the cap. */
export function effectiveReserve(configured: number, cap: number): number {
  return Math.min(configured, Math.floor(cap / 2));
}

export function resolveReadBudget(input: Partial<ReadBudget> | undefined): Readonly<ReadBudget> {
  const budget = { ...DEFAULT_READ_BUDGET, ...input };
  if (!positiveInt(budget.maxNodes) || !Number.isSafeInteger(budget.trustedSlots) || budget.trustedSlots < 0 || budget.trustedSlots > budget.maxNodes) {
    throw new RangeError('read budget must be positive integers with trustedSlots <= maxNodes');
  }
  return Object.freeze(budget);
}

/** Sliding-window write counter per principal key. */
export class WriteRate {
  readonly #stamps = new Map<string, number[]>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
  ) {}

  /** Records a write for `key` at `now`. Returns false (and records nothing) when over the limit. */
  take(key: string, now: number): boolean {
    const recent = (this.#stamps.get(key) ?? []).filter((at) => at > now - this.windowMs && at <= now);
    if (recent.length >= this.limit) {
      this.#stamps.set(key, recent);
      return false;
    }
    recent.push(now);
    this.#stamps.set(key, recent);
    return true;
  }
}

/**
 * Trims a view to the read budget. Trusted nodes fill up to trustedSlots
 * first (newest first), then the remaining slots take the newest other
 * nodes. Edges and anchors that touch a dropped node are dropped too.
 * Original node order is kept. Returns the view and how many nodes were cut.
 */
export function applyReadBudget(view: BoardView, budget: Readonly<ReadBudget>): { view: BoardView; omitted: number } {
  if (view.nodes.length <= budget.maxNodes) return { view, omitted: 0 };
  const newestFirst = view.nodes.map((node, index) => ({ node, index })).reverse();
  const keep = new Set<number>();
  for (const { node, index } of newestFirst) {
    if (keep.size >= budget.trustedSlots) break;
    if (node.taint === 'trusted') keep.add(index);
  }
  for (const { index } of newestFirst) {
    if (keep.size >= budget.maxNodes) break;
    keep.add(index);
  }
  const nodes: InvestigationNode[] = view.nodes.filter((_, index) => keep.has(index));
  const ids = new Set(nodes.map((node) => node.id));
  return {
    view: {
      ...view,
      nodes,
      edges: view.edges.filter((edge) => ids.has(edge.from) && ids.has(edge.to)),
      anchors: view.anchors.filter((anchor) => ids.has(anchor.nodeId)),
    },
    omitted: view.nodes.length - nodes.length,
  };
}

/** Longest delay setTimeout honours; larger values fire at once, which would turn a long timeout into none. */
export const MAX_TIMER_MS = 2 ** 31 - 1;
