/**
 * Turns a correlated detection alert into an Evidence Vault finding.
 *
 * The alert's evidence is built from `matchedContent`, which is attacker
 * traffic, so the whole finding (title, description and every evidence
 * entry) passes SCP before the vault sees it. The vault gates again on add.
 */

import type { EvidenceVault } from '../evidence/index.js';
import type { SCPClient } from '../governance/scp-client.js';
import { KillChainPhase, type Finding } from '../types/index.js';
import type { CorrelatedAlert } from './types.js';

export function correlatedAlertFinding(correlated: CorrelatedAlert): Finding {
  return {
    id: correlated.id,
    title: correlated.aiAgentDetected
      ? `AI Agent Detected: ${correlated.frameworkId ?? 'Unknown'}`
      : `Correlated Alert: ${correlated.description.slice(0, 80)}`,
    description: correlated.description,
    severity: correlated.severity,
    targetId: correlated.sourceIP ?? 'unknown',
    operatorId: 'detection-engine',
    phase: KillChainPhase.RECON,
    evidence: correlated.alerts.map((alert) => ({
      type: 'log' as const,
      content: `${alert.ruleName}: ${alert.matchedContent ?? alert.description}`,
      timestamp: alert.timestamp,
    })),
    discoveredAt: correlated.timestamp,
  };
}

/** Gates and stores a correlated alert. Returns the stored finding, or undefined if SCP blocked it. */
export async function persistCorrelatedAlert(correlated: CorrelatedAlert, vault: EvidenceVault, scp?: SCPClient): Promise<Finding | undefined> {
  const finding = correlatedAlertFinding(correlated);
  if (scp) {
    const result = await scp.runPipeline(
      JSON.stringify({ title: finding.title, description: finding.description, evidence: finding.evidence.map((e) => e.content) }),
      'state',
    );
    if (result.action === 'blocked') return undefined;
  }
  return vault.addFinding(finding);
}
