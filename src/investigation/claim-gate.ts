/**
 * Governance check that runs before a worker may claim an intent.
 *
 * Order, all fail closed:
 *   1. The intent's target must be in the mission's authorized scope.
 *   2. The intent's tool goes through the existing RiskTierGate
 *      (low: allow, med: scope check, high or unknown: approval needed).
 *   3. Approval needed goes to the HITL gate. No HITL gate, a denial,
 *      a timeout or an error all refuse the claim.
 *
 * This composes the existing controls. It does not replace or loosen them.
 */

import type { HITLGateManager } from '../governance/hitl.js';
import { RiskTierGate, type RiskTier } from '../governance/risk-tiers.js';
import { isTargetInAuthorizedScope } from '../governance/scope-match.js';
import { ARCHETYPE_FIELD, TOOL_FIELD, canonicalIntentTarget } from './fields.js';
import { PRINCIPAL_ID } from './principals.js';

export interface ClaimRequest {
  missionId: string;
  intentId: string;
  worker: string;
  /** Operator archetype shown to the human on an approval request. */
  workerArchetype?: string;
  target: string;
  tool: string;
}

export interface ClaimDecision {
  allowed: boolean;
  tier: RiskTier;
  /** True when a human approved a high-tier claim through HITL. */
  humanApproved: boolean;
  reason?: string;
}

export interface ClaimGateOptions {
  /** The mission's authorized scope patterns (see isTargetInAuthorizedScope). */
  scope: readonly string[];
  /** Risk-tier gate. Defaults to one seeded with `scope`. */
  riskTiers?: RiskTierGate;
  /** Human approval for high-tier claims. Without it, high-tier claims are refused. */
  hitl?: HITLGateManager;
}

/**
 * Builds the human-facing approval text from structured, grammar-checked
 * fields only, each quoted and capped. No caller free text reaches it.
 */
export function approvalDescription(request: Pick<ClaimRequest, 'intentId' | 'missionId' | 'tool' | 'target'>): string {
  const quote = (value: string) => JSON.stringify(value.slice(0, 128));
  return `Claim intent ${quote(request.intentId)} in mission ${quote(request.missionId)}: tool ${quote(request.tool)} against target ${quote(request.target)}`;
}

export class ClaimGate {
  private readonly scope: readonly string[];
  private readonly riskTiers: RiskTierGate;
  private readonly hitl?: HITLGateManager;
  /** Intents with an approval prompt in flight. At most one prompt per intent at a time. */
  private readonly approvalsInFlight = new Set<string>();

  constructor(options: ClaimGateOptions) {
    this.scope = [...options.scope];
    this.riskTiers = options.riskTiers ?? new RiskTierGate([...options.scope]);
    this.hitl = options.hitl;
  }

  /** True when `target` is inside the mission scope. Used at proposal time too. */
  inScope(target: string): boolean {
    return typeof target === 'string' && target.trim() !== '' && isTargetInAuthorizedScope(target, this.scope);
  }

  tierFor(tool: string): RiskTier {
    return this.riskTiers.getToolTier(tool);
  }

  async check(request: ClaimRequest): Promise<ClaimDecision> {
    const tier = this.tierFor(request.tool);
    const deny = (reason: string): ClaimDecision => ({ allowed: false, tier, humanApproved: false, reason });

    // Structured fields only: nothing here may carry free text into an approval prompt.
    if (typeof request.worker !== 'string' || !PRINCIPAL_ID.test(request.worker)) return deny('claim needs a valid worker id');
    if (typeof request.tool !== 'string' || !TOOL_FIELD.test(request.tool)) return deny('claim needs a valid tool name');
    if (request.workerArchetype !== undefined && (typeof request.workerArchetype !== 'string' || !ARCHETYPE_FIELD.test(request.workerArchetype))) {
      return deny('claim needs a valid worker archetype');
    }
    let target: string;
    try {
      target = canonicalIntentTarget(request.target);
    } catch {
      return deny('claim needs a valid target');
    }
    if (target !== request.target) return deny('claim target is not in canonical form');
    if (!this.inScope(target)) {
      return deny('target not in authorized scope');
    }

    let gate;
    try {
      gate = await this.riskTiers.checkGate(request.tool, request.target);
    } catch {
      return deny('risk-tier gate failed');
    }
    if (gate.allowed) {
      return { allowed: true, tier: gate.tier, humanApproved: false };
    }
    if (!gate.requiresApproval) {
      // Fixed reason: the risk-tier gate's own reason can echo the target.
      return { allowed: false, tier: gate.tier, humanApproved: false, reason: 'risk-tier gate refused' };
    }
    if (!this.hitl) {
      return { allowed: false, tier: gate.tier, humanApproved: false, reason: 'APPROVAL_NEEDED: no HITL gate configured' };
    }

    // One prompt per intent: a second worker racing for the same intent is
    // refused at once instead of stacking another prompt on the human.
    const flightKey = JSON.stringify([request.missionId, request.intentId]);
    if (this.approvalsInFlight.has(flightKey)) {
      return { allowed: false, tier: gate.tier, humanApproved: false, reason: 'approval already pending for this intent' };
    }
    this.approvalsInFlight.add(flightKey);
    let approved = false;
    try {
      // Only a literal true approves. Truthy values ("yes", 1, {}) refuse.
      approved = (await this.hitl.requestApproval(
        request.worker,
        request.workerArchetype ?? 'board-worker',
        request.tool,
        approvalDescription(request),
        gate.tier,
      )) === true;
    } catch {
      approved = false;
    } finally {
      this.approvalsInFlight.delete(flightKey);
    }
    return approved
      ? { allowed: true, tier: gate.tier, humanApproved: true }
      : { allowed: false, tier: gate.tier, humanApproved: false, reason: 'HITL: approval denied' };
  }
}
