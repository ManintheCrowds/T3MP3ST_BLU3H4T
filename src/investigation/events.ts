/**
 * Board journal records. Every accepted board mutation becomes one event,
 * and replaying the events in order rebuilds the board. Free text in an
 * event has already passed the board's content gate.
 */

import type { RiskTier } from '../governance/risk-tiers.js';
import type { PrincipalKind } from './principals.js';
import type { InvestigationEdgeKind } from './types.js';

/** A principal as recorded in the journal. Authority comes from the live handle, not from this record. */
export interface PrincipalRef {
  kind: PrincipalKind;
  id: string;
}

export const BOARD_EVENT_VERSION = 1;

interface Base {
  v: typeof BOARD_EVENT_VERSION;
  seq: number;
  at: string;
  missionId: string;
}

export type BoardEventBody =
  | { type: 'goal_added'; nodeId: string; by: PrincipalRef; text: string }
  | {
      type: 'intent_proposed';
      nodeId: string;
      by: PrincipalRef;
      text: string;
      target: string;
      tool: string;
      from: { nodeId: string; edge: Extract<InvestigationEdgeKind, 'spawns' | 'derived_from'> }[];
    }
  | { type: 'intent_claimed'; intentId: string; by: PrincipalRef; tier: RiskTier; humanApproved: boolean }
  | { type: 'intent_released'; intentId: string; by: PrincipalRef }
  | { type: 'intent_expired'; intentId: string; by: PrincipalRef }
  | { type: 'intent_concluded'; intentId: string; by: PrincipalRef }
  | { type: 'fact_recorded'; nodeId: string; intentId: string; by: PrincipalRef; text: string }
  | { type: 'finding_linked'; nodeId: string; intentId: string; by: PrincipalRef; findingRef: string }
  | { type: 'hint_added'; nodeId: string; by: PrincipalRef; text: string; about?: string }
  | { type: 'anchor_added'; nodeId: string; assetId: string; by: PrincipalRef }
  | { type: 'reason_acquired'; by: PrincipalRef }
  | { type: 'reason_released'; by: PrincipalRef }
  | { type: 'reason_expired'; by: PrincipalRef }
  | { type: 'leases_dropped_on_open'; intentIds: string[] }
  | { type: 'board_opened_ungated' };

export type BoardEvent = Base & BoardEventBody;

export type BoardEventType = BoardEvent['type'];

export const BOARD_EVENT_TYPES: ReadonlySet<BoardEventType> = new Set<BoardEventType>([
  'goal_added',
  'intent_proposed',
  'intent_claimed',
  'intent_released',
  'intent_expired',
  'intent_concluded',
  'fact_recorded',
  'finding_linked',
  'hint_added',
  'anchor_added',
  'reason_acquired',
  'reason_released',
  'reason_expired',
  'leases_dropped_on_open',
  'board_opened_ungated',
]);
