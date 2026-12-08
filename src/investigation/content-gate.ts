/**
 * The single seam every investigation-board read and write passes through.
 *
 * There is no default: a board needs a configured gate or the explicit
 * UNSAFE_NO_CONTENT_GATE opt-out. Writes map to SCP sink `state`, reads to
 * sink `llm_context`. The board enforces the contract around the gate
 * (closed verdicts, deadline, fixed point, view checks, re-gate on load);
 * see docs/governance/investigation-board.md.
 */

import type { PrincipalKind } from './principals.js';
import type { InvestigationEdge, InvestigationAnchor, InvestigationKind, InvestigationNode, NodeOrigin } from './types.js';
import type { RiskTier } from '../governance/risk-tiers.js';

/** Mirrors the subset of SCPSink values the board uses. */
export type BoardSink = 'state' | 'llm_context';

/** What a board write wants to store. `text` is the free text a gate may inspect or sanitize. */
export interface BoardWrite {
  sink: 'state';
  missionId: string;
  /** The node kind being written. */
  kind: InvestigationKind;
  /** Id of the principal behind the write (same as principal.id). */
  author: string;
  /** The authenticated principal behind the write. */
  principal: { kind: PrincipalKind; id: string };
  /** Where the content comes from, set by the board, never by input. */
  origin: NodeOrigin;
  text: string;
  /** Structured, non-free-text fields for context (intent target and tool). Read-only for the gate. */
  fields?: Readonly<Record<string, string>>;
  /**
   * 'live' for a new write; 'replay' when the board re-checks a journaled
   * record on open. The board stores nothing new on replay: the text must
   * come back allowed and unchanged or the record is quarantined.
   */
  source?: 'live' | 'replay';
}

export type BoardWriteVerdict =
  | { action: 'allow'; text: string }
  | { action: 'reject'; reason: string };

export interface IntentState {
  id: string;
  target: string;
  tool: string;
  status: 'open' | 'claimed' | 'concluded';
  /** Id of the claim holder. */
  worker?: string;
  workerKind?: PrincipalKind;
  claimedAt?: string;
  lastHeartbeatAt?: string;
  expiresAt?: string;
  concludedAt?: string;
  tier?: RiskTier;
  humanApproved?: boolean;
}

export interface ReasonLockState {
  holder: string;
  holderKind: PrincipalKind;
  acquiredAt: string;
  lastHeartbeatAt: string;
  expiresAt: string;
}

/** A point-in-time copy of the board. Nothing in it aliases live state. */
export interface BoardView {
  missionId: string;
  generatedAt: string;
  /** 'none' when the board was built with UNSAFE_NO_CONTENT_GATE. */
  contentGate: 'configured' | 'none';
  nodes: InvestigationNode[];
  edges: InvestigationEdge[];
  anchors: InvestigationAnchor[];
  intents: IntentState[];
  reason?: ReasonLockState;
  /** Set when the read budget left nodes out of this view. */
  omittedNodes?: number;
}

export interface BoardRead {
  sink: 'llm_context';
  missionId: string;
  /** Id of the principal asking to read. */
  reader: string;
  principal: { kind: PrincipalKind; id: string };
  view: BoardView;
}

export type BoardReadVerdict =
  | { action: 'allow'; view: BoardView }
  | { action: 'reject'; reason: string };

export interface BoardContentGate {
  /**
   * Optional. When set, the board caches allowed read verdicts keyed by this
   * version, the reader and the view content. Change it whenever the gate's
   * policy changes. Leave it unset to inspect every read.
   */
  readonly policyVersion?: string;
  /** Runs before any free text is stored on the board. */
  inspectWrite(write: BoardWrite): Promise<BoardWriteVerdict>;
  /** Runs before any board view leaves the board (agent prompts, exports). */
  inspectRead(read: BoardRead): Promise<BoardReadVerdict>;
}

/**
 * Explicit opt-out: a board built with this stores and returns content
 * unchanged. It is for tests and local experiments only. A board using it
 * stamps `contentGate: 'none'` on every view and export and journals a
 * `board_opened_ungated` event, so the missing gate is never silent.
 * There is no default: a board without a contentGate refuses to start.
 */
export const UNSAFE_NO_CONTENT_GATE: BoardContentGate & { readonly unsafe: true } = Object.freeze({
  unsafe: true as const,
  async inspectWrite(write: BoardWrite): Promise<BoardWriteVerdict> {
    return { action: 'allow', text: write.text };
  },
  async inspectRead(read: BoardRead): Promise<BoardReadVerdict> {
    return { action: 'allow', view: read.view };
  },
});

export function isUnsafeNoContentGate(gate: unknown): boolean {
  return gate === UNSAFE_NO_CONTENT_GATE;
}

/**
 * Closed vocabularies for a BoardView. The gate validates a read view against
 * them and the prompt renderer refuses anything outside them, so a forged
 * origin/taint/kind can never reach a prompt label (Auditor L1, mutant R9).
 */
export const NODE_KINDS: ReadonlySet<string> = new Set(['goal', 'intent', 'fact', 'finding', 'hint']);
export const EDGE_KINDS: ReadonlySet<string> = new Set(['spawns', 'yields', 'derived_from', 'proves', 'informs']);
export const INTENT_STATUS: ReadonlySet<string> = new Set(['open', 'claimed', 'concluded']);
export const PRINCIPAL_KINDS: ReadonlySet<string> = new Set(['human', 'worker']);
export const NODE_ORIGINS: ReadonlySet<string> = new Set(['operator_human', 'llm_worker', 'tool', 'system']);
export const NODE_TAINTS: ReadonlySet<string> = new Set(['trusted', 'tainted']);
