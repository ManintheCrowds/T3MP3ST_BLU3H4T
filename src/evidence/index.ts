/**
 * T3MP3ST Evidence Vault
 *
 * Manages findings, credentials, and evidence chain of custody.
 */

import { EventEmitter } from 'eventemitter3';
import { randomUUID } from 'crypto';
import type {
  Finding,
  Credential,
  Evidence,
  Severity,
  Vulnerability,
} from '../types/index.js';
import { gateLiveFinding } from './gate.js';
import { quoteMatches } from './quote-gate.js';
import { createSCPClient, type SCPClient } from '../governance/scp-client.js';

// =============================================================================
// CREDENTIAL REDACTION — secrets NEVER leave the process in an API/LLM output
// =============================================================================

/** A credential shaped for output: the raw `secret` is stripped, replaced by a boolean
 *  flag that it was captured. Mirrors the repo's redaction posture (secrets are summarized,
 *  never copied into responses/prompts). */
export type RedactedCredential = Omit<Credential, 'secret'> & { secretCaptured: boolean };

/** Strip the raw secret from a credential for any outward-facing surface (API responses,
 *  reports). Keeps all non-sensitive metadata + a `secretCaptured` flag; never the value. */
export function redactCredential(c: Credential): RedactedCredential {
  const { secret, ...rest } = c;
  return { ...rest, secretCaptured: Boolean(secret) };
}

// =============================================================================
// EVENTS
// =============================================================================

export interface EvidenceVaultEvents {
  'finding:added': Finding;
  'finding:updated': Finding;
  'finding:verified': Finding;
  'finding:gate-blocked': Finding;
  // Only identifiers and a length leave on a block, never the blocked text itself (TW L2).
  'finding:scp_blocked': { id: string; tier: string; length: number };
  'evidence:scp_blocked': { findingId: string; tier: string; contentLength: number };
  'credential:scp_blocked': { credentialId: string; tier: string };
  'credential:added': Credential;
  'credential:validated': Credential;
  'evidence:added': { findingId: string; evidence: Evidence };
}

// =============================================================================
// SEVERITY SCORING
// =============================================================================

export const SEVERITY_SCORES: Record<Severity, number> = {
  critical: 10,
  high: 7.5,
  medium: 5,
  low: 2.5,
  info: 0,
};

export function cvssToSeverity(cvss: number): Severity {
  if (cvss >= 9.0) return 'critical';
  if (cvss >= 7.0) return 'high';
  if (cvss >= 4.0) return 'medium';
  if (cvss >= 0.1) return 'low';
  return 'info';
}

const EVIDENCE_TYPES = new Set<Evidence['type']>([
  'screenshot', 'log', 'request', 'response', 'file', 'command', 'output',
]);

function parseScpJson(content: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(content);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return undefined;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

const isStringArray = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

/** Every free-text field of a finding that can carry target-derived text. All of it is gated. */
function findingTextFields(f: Partial<Finding>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (f.title !== undefined) out.title = f.title;
  if (f.description !== undefined) out.description = f.description;
  if (f.remediation !== undefined) out.remediation = f.remediation;
  if (f.references !== undefined) out.references = f.references;
  if (f.cve !== undefined) out.cve = f.cve;
  if (f.cwe !== undefined) out.cwe = f.cwe;
  if (f.evidence !== undefined) out.evidence = f.evidence;
  return out;
}

function applySanitizedFindingFields(finding: Partial<Finding>, sanitized: Record<string, unknown>): void {
  if (typeof sanitized.title === 'string') finding.title = sanitized.title;
  if (typeof sanitized.description === 'string') finding.description = sanitized.description;
  if (typeof sanitized.remediation === 'string') finding.remediation = sanitized.remediation;
  if (isStringArray(sanitized.references)) finding.references = sanitized.references;
  if (isStringArray(sanitized.cve)) finding.cve = sanitized.cve;
  if (isStringArray(sanitized.cwe)) finding.cwe = sanitized.cwe;
  if (Array.isArray(sanitized.evidence) && finding.evidence && sanitized.evidence.length === finding.evidence.length) {
    finding.evidence.forEach((ev, i) => {
      const s = (sanitized.evidence as unknown[])[i];
      if (s && typeof s === 'object') applySanitizedEvidenceFields(ev, s as Record<string, unknown>);
    });
  }
}

/** Fields updateFinding may change. Identity, provenance and verification fields are not updatable. */
const UPDATABLE_FINDING_FIELDS = new Set<keyof Finding>(['title', 'description', 'severity', 'cvss', 'cve', 'cwe', 'remediation', 'references', 'exploitedAt']);

function applySanitizedEvidenceFields(evidence: Evidence, sanitized: Record<string, unknown>): void {
  if (typeof sanitized.type === 'string' && EVIDENCE_TYPES.has(sanitized.type as Evidence['type'])) {
    evidence.type = sanitized.type as Evidence['type'];
  }
  if (typeof sanitized.content === 'string') evidence.content = sanitized.content;
  if (typeof sanitized.timestamp === 'number') evidence.timestamp = sanitized.timestamp;
  if (
    sanitized.metadata !== undefined
    && sanitized.metadata !== null
    && typeof sanitized.metadata === 'object'
    && !Array.isArray(sanitized.metadata)
  ) {
    evidence.metadata = sanitized.metadata as Record<string, unknown>;
  }
}

// =============================================================================
// EVIDENCE VAULT
// =============================================================================

export class EvidenceVault extends EventEmitter<EvidenceVaultEvents> {
  private findings: Map<string, Finding> = new Map();
  private credentials: Map<string, Credential> = new Map();
  /** Never unset: a vault with no client configured still gates with a default (enabled) SCP client. */
  private scp: SCPClient = createSCPClient();

  setSCPClient(scp: SCPClient): void {
    if (!scp) throw new Error('EvidenceVault needs an SCP client');
    // No gate off switch: refuse a disabled client (TW M6 / Auditor M1, FC16).
    if (typeof scp.isEnabled === 'function' && !scp.isEnabled()) {
      throw new Error('EvidenceVault refuses a disabled SCP client');
    }
    this.scp = scp;
  }

  /** Gates every free-text field of a (partial) finding. Returns false if SCP blocked it. */
  private async gateFindingText(target: Partial<Finding>): Promise<boolean> {
    const fields = findingTextFields(target);
    if (Object.keys(fields).length === 0) return true;
    const scpResult = await this.scp.runPipeline(JSON.stringify(fields), 'state');
    if (scpResult.action === 'blocked') return false;
    if (scpResult.action === 'sanitized') {
      const sanitized = parseScpJson(scpResult.content);
      if (!sanitized) return false;
      applySanitizedFindingFields(target, sanitized);
    }
    return true;
  }

  /**
   * Add a finding (SCP-gated: content is inspected before persistence)
   */
  async addFinding(finding: Finding): Promise<Finding | undefined> {
    if (!finding.id) {
      finding.id = randomUUID();
    }

    if (!(await this.gateFindingText(finding))) {
      this.emit('finding:scp_blocked', { id: finding.id ?? '', tier: 'injection', length: (finding.description ?? '').length });
      return undefined;
    }

    this.findings.set(finding.id, finding);
    this.emit('finding:added', finding);
    return finding;
  }

  /**
   * Update a finding (SCP-gated). Only UPDATABLE_FINDING_FIELDS are applied;
   * id, target, operator, evidence (use addEvidence) and verification fields
   * are ignored. Text fields pass SCP first; a block changes nothing.
   */
  async updateFinding(findingId: string, updates: Partial<Finding>): Promise<Finding | undefined> {
    const finding = this.findings.get(findingId);
    if (!finding) return undefined;
    const picked: Partial<Finding> = {};
    for (const [key, value] of Object.entries({ ...updates })) {
      if (UPDATABLE_FINDING_FIELDS.has(key as keyof Finding) && value !== undefined) {
        (picked as Record<string, unknown>)[key] = structuredClone(value);
      }
    }
    if (!(await this.gateFindingText(picked))) {
      this.emit('finding:scp_blocked', { id: finding.id ?? '', tier: 'injection', length: (finding.description ?? '').length });
      return undefined;
    }
    Object.assign(finding, picked);
    this.emit('finding:updated', finding);
    return finding;
  }

  /**
   * Verify a finding — through the honesty gate. A finding is marked verified ONLY
   * if it passes the live verification gate (real tool-output provenance). Otherwise
   * it is left UNVERIFIED with the gate's reasons recorded — the gate is the door.
   */
  verifyFinding(findingId: string, quote: string): Finding | undefined {
    const finding = this.findings.get(findingId);
    if (!finding) return finding;
    const gate = gateLiveFinding(finding);
    const quoteGate = gate.passed ? quoteMatches(finding.evidence, quote) : { passed: false, reasons: [] as string[] };
    const reasons = gate.passed ? [...gate.reasons, ...quoteGate.reasons] : gate.reasons;
    const passed = gate.passed && quoteGate.passed;
    finding.verifyGate = { passed, provenance: gate.provenance, reasons, checkedAt: gate.checkedAt };
    if (passed) {
      finding.verifiedAt = Date.now();
      this.emit('finding:verified', finding);
    } else {
      delete finding.verifiedAt;
      this.emit('finding:gate-blocked', finding);
    }
    return finding;
  }

  /**
   * Add evidence to a finding (SCP-gated: content is inspected before persistence)
   */
  async addEvidence(findingId: string, evidence: Evidence): Promise<Finding | undefined> {
    const finding = this.findings.get(findingId);
    if (!finding) {
      return undefined;
    }

    {
      const scpResult = await this.scp.runPipeline(JSON.stringify(evidence), 'state');
      if (scpResult.action === 'blocked') {
        this.emit('evidence:scp_blocked', {
          findingId,
          tier: scpResult.tier,
          contentLength: JSON.stringify(evidence).length,
        });
        return undefined;
      }
      if (scpResult.action === 'sanitized') {
        const sanitized = parseScpJson(scpResult.content);
        if (!sanitized) {
          this.emit('evidence:scp_blocked', {
            findingId,
            tier: scpResult.tier,
            contentLength: JSON.stringify(evidence).length,
          });
          return undefined;
        }
        applySanitizedEvidenceFields(evidence, sanitized);
      }
    }

    finding.evidence.push(evidence);
    this.emit('evidence:added', { findingId, evidence });
    return finding;
  }

  /**
   * Get a finding by ID
   */
  getFinding(findingId: string): Finding | undefined {
    return this.findings.get(findingId);
  }

  /**
   * Get all findings
   */
  getAllFindings(): Finding[] {
    return Array.from(this.findings.values());
  }

  /**
   * Get findings by severity
   */
  getFindingsBySeverity(severity: Severity): Finding[] {
    return this.getAllFindings().filter(f => f.severity === severity);
  }

  /**
   * Get findings by target
   */
  getFindingsByTarget(targetId: string): Finding[] {
    return this.getAllFindings().filter(f => f.targetId === targetId);
  }

  /**
   * Get findings by operator
   */
  getFindingsByOperator(operatorId: string): Finding[] {
    return this.getAllFindings().filter(f => f.operatorId === operatorId);
  }

  /**
   * Get verified findings
   */
  getVerifiedFindings(): Finding[] {
    return this.getAllFindings().filter(f => f.verifiedAt !== undefined);
  }

  /**
   * Add a credential (SCP-gated: source field is inspected before persistence)
   */
  async addCredential(credential: Credential): Promise<Credential | undefined> {
    if (!credential.id) {
      credential.id = randomUUID();
    }

    if (this.scp) {
      const masked = await this.scp.maskSecrets(credential.source);
      const inspection = await this.scp.inspectContent(masked);
      if (inspection.tier === 'injection') {
        this.emit('credential:scp_blocked', { credentialId: credential.id, tier: inspection.tier });
        return undefined;
      }
      credential.source = masked;
    }

    this.credentials.set(credential.id, credential);
    this.emit('credential:added', credential);
    return credential;
  }

  /**
   * Validate a credential
   */
  validateCredential(credentialId: string): Credential | undefined {
    const credential = this.credentials.get(credentialId);
    if (credential) {
      credential.validatedAt = Date.now();
      this.emit('credential:validated', credential);
    }
    return credential;
  }

  /**
   * Get a credential by ID
   */
  getCredential(credentialId: string): Credential | undefined {
    return this.credentials.get(credentialId);
  }

  /**
   * Get all credentials
   */
  getAllCredentials(): Credential[] {
    return Array.from(this.credentials.values());
  }

  /**
   * Get credentials by type
   */
  getCredentialsByType(type: Credential['type']): Credential[] {
    return this.getAllCredentials().filter(c => c.type === type);
  }

  /**
   * Get credentials by target
   */
  getCredentialsByTarget(targetId: string): Credential[] {
    return this.getAllCredentials().filter(c => c.targetId === targetId);
  }

  /**
   * Get vault statistics
   */
  getStats(): {
    totalFindings: number;
    verifiedFindings: number;
    bySeverity: Record<Severity, number>;
    totalCredentials: number;
    validatedCredentials: number;
    riskScore: number;
  } {
    const findings = this.getAllFindings();
    const credentials = this.getAllCredentials();

    const bySeverity: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };

    let riskScore = 0;
    for (const finding of findings) {
      bySeverity[finding.severity]++;
      riskScore += SEVERITY_SCORES[finding.severity];
    }

    return {
      totalFindings: findings.length,
      verifiedFindings: findings.filter(f => f.verifiedAt !== undefined).length,
      bySeverity,
      totalCredentials: credentials.length,
      validatedCredentials: credentials.filter(c => c.validatedAt !== undefined).length,
      riskScore,
    };
  }

  /**
   * Export findings to JSON
   */
  exportFindings(): string {
    return JSON.stringify(this.getAllFindings(), null, 2);
  }

  /**
   * Clear the vault
   */
  clear(): void {
    this.findings.clear();
    this.credentials.clear();
  }
}

// =============================================================================
// FINDING FACTORIES
// =============================================================================

export function createFindingFromVuln(
  vuln: Vulnerability,
  targetId: string,
  operatorId: string,
  phase: Finding['phase']
): Finding {
  return {
    id: randomUUID(),
    title: vuln.name,
    description: vuln.description,
    severity: vuln.severity,
    targetId,
    operatorId,
    phase,
    cvss: vuln.cvss,
    cve: vuln.cve,
    cwe: vuln.cwe,
    evidence: [],
    references: vuln.references,
    discoveredAt: Date.now(),
  };
}

export function createMisconfigFinding(
  title: string,
  description: string,
  severity: Severity,
  targetId: string,
  operatorId: string,
  phase: Finding['phase'],
  evidence?: Evidence[]
): Finding {
  return {
    id: randomUUID(),
    title,
    description,
    severity,
    targetId,
    operatorId,
    phase,
    evidence: evidence || [],
    discoveredAt: Date.now(),
  };
}
