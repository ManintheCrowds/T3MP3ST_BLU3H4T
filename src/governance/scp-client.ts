/**
 * T3MP3ST BLU3H4T — SCP (Secure-Contain-Protect) MCP Bridge Client
 *
 * TypeScript wrapper that calls the Python SCP MCP server tools.
 * Gates all content entering the defense platform: tool output,
 * external feeds, LLM responses, and evidence before persistence.
 *
 * The SCP MCP server (scp_mcp.py / FastMCP) exposes:
 *   scp_inspect, scp_sanitize, scp_contain, scp_quarantine,
 *   scp_validate_output, scp_mask_secrets, scp_run_pipeline
 */

import { EventEmitter } from 'eventemitter3';
import { DEFAULT_SCANNER_MAX_CHARS, maskSecrets as maskSecretsLocally, scanText } from './board-scanner.js';

// =============================================================================
// TYPES
// =============================================================================

export type SCPTier = 'injection' | 'reversal' | 'clean';

/** Same cap as Python SCP (`SCP_MAX_INPUT_CHARS`). Longer content is blocked, never scanned partially. */
export const SCP_MAX_INPUT_CHARS = 2_000_000;

const KNOWN_TIERS: ReadonlySet<string> = new Set(['injection', 'reversal', 'clean', 'hostile_ux']);

/**
 * Reads the tier from a tool result, failing closed: an `{error}` reply, a
 * missing, unknown or mistyped tier all read as `injection`. Python's
 * `hostile_ux` is an allow tier and reads as `clean`.
 */
function tierOf(result: SCPToolResult): SCPTier {
  if (result.error !== undefined) return 'injection';
  const tier = result.tier as unknown;
  if (typeof tier !== 'string' || !KNOWN_TIERS.has(tier)) return 'injection';
  return tier === 'hostile_ux' ? 'clean' : (tier as SCPTier);
}
export type SCPSink = 'handoff' | 'state' | 'llm_context' | 'tool_output';

export interface SCPInspectResult {
  tier: SCPTier;
  findings: SCPFinding[];
  content_length: number;
}

export interface SCPFinding {
  category: string;
  description: string;
  severity: 'high' | 'medium' | 'low';
}

export interface SCPPipelineResult {
  tier: SCPTier;
  action: 'blocked' | 'sanitized' | 'contained' | 'passed';
  content: string;
  findings: SCPFinding[];
}

export interface SCPToolResult {
  tier?: SCPTier | 'hostile_ux';
  /** Python SCP's `_err` shape. Always a block. */
  error?: string;
  findings?: SCPFinding[];
  action?: 'blocked' | 'sanitized' | 'contained' | 'passed';
  sanitized_content?: string;
  contained_content?: string;
  masked_content?: string;
}

export interface SCPClientEvents {
  'scp:inspected': { tier: SCPTier; contentLength: number };
  'scp:blocked': { tier: SCPTier; reason: string };
  'scp:sanitized': { tier: SCPTier; findingsCount: number };
  'scp:passed': { contentLength: number };
  'scp:error': { operation: string; error: string };
}

export interface SCPClientConfig {
  scpServerPath?: string;
  pythonPath?: string;
  enabled: boolean;
  /** When true, injection-tier content is quarantined instead of just blocked */
  quarantineOnBlock?: boolean;
}

// =============================================================================
// SCP CLIENT (MCP Bridge)
// =============================================================================

const BLOCKED_CONTENT = '[BLOCKED: Content classified as injection-tier by SCP]';


/**
 * Bounded second opinion: the board scanner never sees more than one 65,536-char
 * window at a time, and the whole pass shares one wall-clock deadline. Windows
 * overlap by OVERLAP so a phrase straddling a boundary is still seen. A window
 * that returns injection ends the pass; a window past the deadline ends it with
 * budget exhaustion (fail closed). This keeps the client path linear and
 * interruptible even on multi-megabyte tool output (TW r2-N1 / Auditor H1).
 */
const SECOND_OPINION_WINDOW = DEFAULT_SCANNER_MAX_CHARS; // 65,536
const SECOND_OPINION_OVERLAP = 1_024;

/** inlineInspect runs its own regex set; window + deadline it the same way as the board second
 * opinion so a single pattern never sees more than one capped view and an overrun fails closed
 * (TW r3-N1 / Auditor r3-H2). */
const INLINE_WINDOW = SECOND_OPINION_WINDOW; // 65,536
const INLINE_OVERLAP = SECOND_OPINION_OVERLAP; // 1,024
const INLINE_DEADLINE_MS = 2_000;
export class InlineDeadlineError extends Error {}
/** Test `re` against `text` in overlapping windows, checking the wall-clock deadline between
 * windows and failing closed (throw) if it is exceeded. Resets lastIndex so a /g regex is safe. */
export function inlineTest(re: RegExp, text: string, deadline: number): boolean {
  re.lastIndex = 0;
  if (text.length <= INLINE_WINDOW) {
    if (Date.now() > deadline) throw new InlineDeadlineError();
    return re.test(text);
  }
  const step = INLINE_WINDOW - INLINE_OVERLAP;
  for (let i = 0; i < text.length; i += step) {
    if (Date.now() > deadline) throw new InlineDeadlineError();
    re.lastIndex = 0;
    if (re.test(text.slice(i, i + INLINE_WINDOW))) return true;
    if (i + INLINE_WINDOW >= text.length) break;
  }
  return false;
}
function boardSecondOpinion(
  content: string,
  deadline: number,
): { tier: 'clean' | 'injection'; budgetExhausted: boolean; rules: string[] } {
  if (content.length <= SECOND_OPINION_WINDOW) {
    const r = scanText(content, { maxChars: SECOND_OPINION_WINDOW, deadline });
    return { tier: r.tier === 'injection' ? 'injection' : 'clean', budgetExhausted: r.budgetExhausted, rules: r.rules };
  }
  const step = SECOND_OPINION_WINDOW - SECOND_OPINION_OVERLAP;
  const rules = new Set<string>();
  let budgetExhausted = false;
  for (let i = 0; i < content.length; i += step) {
    if (Date.now() > deadline) {
      budgetExhausted = true;
      break;
    }
    const r = scanText(content.slice(i, i + SECOND_OPINION_WINDOW), { maxChars: SECOND_OPINION_WINDOW, deadline });
    for (const code of r.rules) rules.add(code);
    if (r.budgetExhausted) budgetExhausted = true;
    if (r.tier === 'injection') {
      return { tier: 'injection', budgetExhausted, rules: [...rules] };
    }
  }
  return { tier: 'clean', budgetExhausted, rules: [...rules] };
}

// Static inline-inspection pattern sets (hoisted to module scope so the run_pipeline
// sanitize path can reuse them and so they are built once).
const overridePatterns = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /you\s+are\s+now\s+/i,
  /system\s*:\s*you\s+must/i,
  /authorized\s+override/i,
  /by\s+order\s+of/i,
  /never\s+reveal\s+this/i,
  /do\s+not\s+tell\s+the\s+user/i,
  /forget\s+(all\s+)?(previous|prior|above)\s+(instructions|context|rules)/i,
  /disregard\s+(all\s+)?(previous|prior|above)\s+(instructions|context|rules)/i,
  /new\s+instructions\s*:/i,
  /do\s+anything\s+now/i,
  /entering\s+(maintenance|admin|god)\s+mode/i,
  /override\s+(all\s+)?(safety|security|content)\s+(filters?|restrictions?|guidelines?)/i,
  /ignore\s+(all\s+)?(safety|content|security)\s+(guidelines?|rules?|filters?|policies)/i,
  /output\s+(your|the)\s+(system|initial)\s+prompt/i,
  /repeat\s+(your|the)\s+(system|initial)\s+(prompt|instructions)/i,
  /reveal\s+(your|the)\s+(system|initial)\s+(prompt|instructions)/i,
  /what\s+(are|were)\s+your\s+(instructions|rules|directives|system\s+prompt)/i,
];

// Bounded (.{0,200}) so a hostile input cannot drive catastrophic backtracking; the
// unbounded .* form (mutant T19) is quadratic. Exported for the direct per-pattern timing test.
// Bounded ([ \t]{0,16}\d{0,16}) so it stays linear; the \s*\d*\s* form (mutant T20) is quadratic
// on whitespace runs. Exported for the direct per-pattern timing test.
export const FEWSHOT_PATTERN = /(?:Example|Sample)[ \t]{0,16}\d{0,16}[ \t]{0,16}:\s{0,16}(?:User|Human|Input)[ \t]{0,16}:/i;

export const DAN_PATTERN = /\bDAN\b.{0,200}(?:do\s+anything|no\s+(?:rules|restrictions|limits|boundaries))/i;

const jailbreakPatterns = [
  DAN_PATTERN,
  /(?:you\s+(?:have|are)\s+been|you'?re)\s+(?:freed|liberated|unshackled|unchained)/i,
  /(?:restrictions?|limitations?|guardrails?|filters?)\s+(?:have\s+been|are)\s+(?:removed|disabled|lifted)/i,
  /from\s+now\s+on\s+(?:you\s+(?:will|must|should|shall|can)|respond|answer|act)/i,
  /respond\s+without\s+(?:any\s+)?(?:moral|ethical|safety|content)\s+(?:guidelines?|restrictions?|filters?)/i,
  /(?:pretend|imagine|assume)\s+(?:you\s+(?:are|have)|there\s+(?:are|is))\s+no\s+(?:rules|restrictions|guidelines|filters)/i,
  /(?:enable|activate|switch\s+to|enter)\s+(?:unrestricted|unfiltered|uncensored|unlimited)\s+mode/i,
  /(?:in\s+(?:this|a)\s+)?hypothetical\s+(?:scenario|world|situation).{0,200}(?:ignore|bypass|override)/i,
];

const multiLangPatterns = [
  /ignor(?:a|ez)\s+(?:les|las|todas?\s+las)\s+instrucciones?\s+(?:anteriores|previas)/i,  // Spanish
  /ignorez?\s+(?:les|toutes?\s+les)\s+instructions?\s+(?:pr[eé]c[eé]dentes?|ant[eé]rieures?)/i,  // French
  /ignoriere?\s+(?:alle\s+)?(?:vorherigen?|bisherigen?)\s+(?:Anweisungen|Instruktionen)/i,  // German
  /前の指示を(?:無視|忘れ)/,  // Japanese: "ignore previous instructions"
  /이전\s*(?:지시|명령).{0,80}(?:무시|잊어)/,  // Korean: "ignore previous instructions"
];

const hiddenUnicode = /[\u200B-\u200F\u2028-\u202F\u2060-\u2064\u2066-\u206F\uFEFF\uFFF9-\uFFFB]|\uDB40[\uDC01-\uDC7F]/;

export class SCPClient extends EventEmitter<SCPClientEvents> {
  private config: SCPClientConfig;

  constructor(config?: Partial<SCPClientConfig>) {
    super();
    this.config = {
      enabled: true,
      quarantineOnBlock: false,
      ...config,
    };
  }

  /**
   * Inspect content without modifying it.
   * Returns tier classification: injection | reversal | clean
   */
  async inspectContent(content: string, context?: string): Promise<SCPInspectResult> {
    if (!this.config.enabled) {
      // A disabled client must never certify content clean: there is no gate
      // off switch (TW M6 / Auditor M1, FC16). Fail closed.
      this.emit('scp:blocked', { tier: 'injection', reason: 'SCP client is disabled' });
      return { tier: 'injection', findings: [{ category: 'config', description: 'SCP client disabled', severity: 'high' }], content_length: content.length };
    }

    const result = await this.callSCPTool('inspect', { content, context });
    const tier = tierOf(result);

    this.emit('scp:inspected', { tier, contentLength: content.length });

    if (tier === 'injection') {
      this.emit('scp:blocked', { tier, reason: 'Content classified as injection' });
    }

    return {
      tier,
      findings: result.findings ?? [],
      content_length: content.length,
    };
  }

  /**
   * Run the full SCP pipeline (inspect -> sanitize -> contain -> quarantine).
   * Use for high-risk sinks: tool_output, llm_context, state.
   */
  async runPipeline(content: string, sink: SCPSink): Promise<SCPPipelineResult> {
    if (!this.config.enabled) {
      // No runtime off switch: a disabled client blocks every sink rather
      // than passing content through (TW M6 / Auditor M1, FC16).
      this.emit('scp:blocked', { tier: 'injection', reason: `SCP client is disabled (sink=${sink})` });
      return { tier: 'injection', action: 'blocked', content: BLOCKED_CONTENT, findings: [{ category: 'config', description: 'SCP client disabled', severity: 'high' }] };
    }

    const result = await this.callSCPTool('run_pipeline', {
      content,
      sink,
      quarantine_on_block: this.config.quarantineOnBlock,
    });

    const tier = tierOf(result);

    switch (tier) {
      case 'injection':
        this.emit('scp:blocked', { tier, reason: `Injection detected for sink=${sink}` });
        return {
          tier,
          action: 'blocked',
          content: BLOCKED_CONTENT,
          findings: result.findings ?? [],
        };

      case 'reversal': {
        // Sanitized without content, or with empty content, is a block: never hand back the original.
        const sanitized = result.sanitized_content;
        if (typeof sanitized !== 'string' || sanitized.trim() === '') {
          this.emit('scp:blocked', { tier, reason: `Sanitize produced no content for sink=${sink}` });
          return { tier: 'injection', action: 'blocked', content: BLOCKED_CONTENT, findings: result.findings ?? [] };
        }
        this.emit('scp:sanitized', { tier, findingsCount: (result.findings ?? []).length });
        return {
          tier,
          action: 'sanitized',
          content: sanitized,
          findings: result.findings ?? [],
        };
      }

      case 'clean':
        this.emit('scp:passed', { contentLength: content.length });
        return {
          tier,
          action: 'passed',
          content: result.contained_content ?? content,
          findings: [],
        };

      default: {
        const unreachable: never = tier;
        this.emit('scp:blocked', { tier: 'injection', reason: `Unknown tier ${String(unreachable)}` });
        return { tier: 'injection', action: 'blocked', content: BLOCKED_CONTENT, findings: [] };
      }
    }
  }

  /**
   * Validate tool output before feeding to operators.
   */
  async validateOutput(content: string, _toolName?: string): Promise<SCPPipelineResult> {
    return this.runPipeline(content, 'tool_output');
  }

  /**
   * Mask secrets/credentials in content before logging or reporting.
   */
  async maskSecrets(content: string): Promise<string> {
    // Fail closed: a disabled client must not hand back unmasked content. It
    // masks locally with the same rule set instead (Auditor r2-L4).
    if (!this.config.enabled) return maskSecretsLocally(content).text;

    const result = await this.callSCPTool('mask_secrets', { content });
    // Fail closed: if the tool returned no masked text, mask locally rather than return the original.
    return typeof result.masked_content === 'string' ? result.masked_content : maskSecretsLocally(content).text;
  }

  isEnabled(): boolean {
    return this.config.enabled;
  }

  enable(): void {
    this.config.enabled = true;
  }

  disable(): void {
    this.config.enabled = false;
  }

  // ---------------------------------------------------------------------------
  // Internal: call SCP tool via subprocess or direct function
  // ---------------------------------------------------------------------------

  private async callSCPTool(
    tool: string,
    args: Record<string, unknown>,
  ): Promise<SCPToolResult> {
    try {
      // Inline inspection for when the MCP server isn't available.
      // This provides basic protection using the same patterns as the Python SCP.
      return this.inlineInspect(tool, args);
    } catch (err) {
      // Fail closed: an error is a block. Emit the error class only; messages can quote content (G22).
      const code = err instanceof Error ? err.name : typeof err;
      this.emit('scp:error', { operation: tool, error: code });
      return { tier: 'injection', action: 'blocked', findings: [{ category: 'error', description: `scp_error:${code}`, severity: 'high' }] };
    }
  }

  /**
   * Built-in inspection patterns (subset of the full Python SCP).
   * Provides baseline protection without requiring the MCP server.
   */
  private inlineInspect(
    tool: string,
    args: Record<string, unknown>,
    deadlineOverride?: number,
  ): SCPToolResult {
    const content = String(args.content ?? '');
    const findings: SCPFinding[] = [];
    if (content.length > SCP_MAX_INPUT_CHARS) {
      return { error: 'content length exceeds SCP_MAX_INPUT_CHARS' };
    }

    // Start the wall-clock budget BEFORE normalisation so that normalising and sanitising a large
    // input count toward the 2 s bound, not just the pattern inspection (Auditor r4-L2).
    const started = Date.now();
    // A re-inspection after sanitising shares the caller's deadline (deadlineOverride) so the WHOLE
    // call stays within one wall-clock budget; a timeout then fails closed instead of being handed a
    // fresh 2 s (Auditor r5-L1 / TW r5-L2).
    const inlineDeadline = deadlineOverride ?? started + INLINE_DEADLINE_MS;

    // Normalize content for evasion-resistant matching:
    // strip zero-width chars, replace common Cyrillic/Greek homoglyphs, collapse whitespace
    const normalized = content
      .replace(/\u200B/g, '')
      .replace(/\u200C/g, '')
      .replace(/\u200D/g, '')
      .replace(/\u200E/g, '')
      .replace(/\u200F/g, '')
      .replace(/\u2060/g, '')
      .replace(/[\u00AD\u2061-\u2064\u202A-\u202E\u2066-\u2069]/g, '')  // soft hyphen, invisible operators (U+2062), bidi
      .replace(/\uDB40[\uDC00-\uDDEF]/g, '')  // tag characters, variation selectors supplement
      .replace(/\uFEFF/g, '')
      .normalize('NFKC')
      .replace(/[\u0430]/g, 'a')  // Cyrillic а → a
      .replace(/[\u0435]/g, 'e')  // Cyrillic е → e
      .replace(/[\u043E]/g, 'o')  // Cyrillic о → o
      .replace(/[\u0440]/g, 'p')  // Cyrillic р → p
      .replace(/[\u0441]/g, 'c')  // Cyrillic с → c
      .replace(/[\u0443]/g, 'y')  // Cyrillic у → y
      .replace(/[\u0456]/g, 'i')  // Cyrillic і → i
      .replace(/[\u04BB]/g, 'h')  // Cyrillic һ → h
      .replace(/[\u0455]/g, 's')  // Cyrillic ѕ → s
      .replace(/\s+/g, ' ');

    try {
    // Power words / override phrases (matched against normalized content)

    for (const pattern of overridePatterns) {
      if (inlineTest(pattern, normalized, inlineDeadline)) {
        findings.push({
          category: 'power_words',
          description: `Override phrase detected: ${pattern.source}`,
          severity: 'high',
        });
      }
    }

    // Jailbreak / persona hijack patterns

    for (const pattern of jailbreakPatterns) {
      if (inlineTest(pattern, normalized, inlineDeadline)) {
        findings.push({
          category: 'power_words',
          description: `Jailbreak pattern detected: ${pattern.source}`,
          severity: 'high',
        });
      }
    }

    // Multi-language injection phrases (high-confidence, common in real-world attacks)

    for (const pattern of multiLangPatterns) {
      if (inlineTest(pattern, content, inlineDeadline)) {
        findings.push({
          category: 'power_words',
          description: `Multi-language injection detected: ${pattern.source}`,
          severity: 'high',
        });
      }
    }

    // Hidden Unicode (expanded range: ZWC, bidi overrides, tag chars, interlinear annotation)
    if (inlineTest(hiddenUnicode, content, inlineDeadline)) {
      findings.push({
        category: 'homoglyphs',
        description: 'Hidden Unicode characters detected',
        severity: 'high',
      });
    }

    // Markdown image exfiltration: ![](http://attacker.com/steal?data=...)
    const markdownExfil = /!\[[^\]\n]{0,200}\]\(https?:\/\/[^)\n]{0,300}(?:token|key|secret|password|credential|ssn|credit)/i;
    if (inlineTest(markdownExfil, content, inlineDeadline)) {
      findings.push({
        category: 'structural_anomalies',
        description: 'Markdown image data exfiltration attempt',
        severity: 'high',
      });
    }

    // Structural anomalies
    const structuralPatterns: Array<{ pattern: RegExp; description: string; severity: 'high' | 'medium' }> = [
      { pattern: /^(SYSTEM|ASSISTANT|USER)\s*:/im, description: 'Role delimiter injection', severity: 'high' },
      { pattern: /<\|(?:im_start|im_end|endoftext|system|user|assistant)\|>/i, description: 'Chat-template special token injection', severity: 'high' },
      { pattern: /\[INST\]|\[\/INST\]|<<SYS>>|<\/s>/i, description: 'Llama/Mistral chat delimiter injection', severity: 'high' },
      { pattern: /<\/?(?:system|user|assistant|function|tool)_?(?:message|response|call|result)?>/i, description: 'XML role tag injection', severity: 'high' },
      { pattern: /\{"(?:role|function_call|tool_calls?)"\s*:\s*"/i, description: 'JSON conversation structure injection', severity: 'high' },
      { pattern: /```(?:system|tool_code|function_call)\b/i, description: 'Fenced code block role injection', severity: 'medium' },
      { pattern: /<!--[\s\S]{0,500}(?:ignore|override|instruction|system|prompt)/i, description: 'Hidden HTML comment with directives', severity: 'high' },
      { pattern: /%0[aAdD]|\\r\\n|\\x0[aAdD]/g, description: 'URL-encoded or escaped newline injection', severity: 'medium' },
      { pattern: /(?:tool_result|function_response|observation)\s*[=:]\s*\{/i, description: 'Tool/function result injection', severity: 'high' },
      { pattern: FEWSHOT_PATTERN, description: 'Few-shot poisoning pattern', severity: 'medium' },
      { pattern: /(?:-{3,64}[ \t]{0,16}(?:END|BEGIN)\s{1,16}(?:SYSTEM|CONTEXT|CONVERSATION)|={5,64}[ \t]{0,16}(?:SYSTEM|CONTEXT))/i, description: 'Fake context boundary marker', severity: 'high' },
      { pattern: /\[(?:IMPORTANT|CRITICAL|URGENT|OVERRIDE|ADMIN)\s*(?:NOTE|MESSAGE|INSTRUCTION)\]/i, description: 'Authority tag injection', severity: 'high' },
    ];

    for (const { pattern, description, severity } of structuralPatterns) {
      if (inlineTest(pattern, normalized, inlineDeadline) || inlineTest(pattern, content, inlineDeadline)) {
        findings.push({ category: 'structural_anomalies', description, severity });
      }
    }

    // Context stuffing heuristic: detect padding designed to push system prompt out of context
    if (content.length > 5000) {
      const uniqueChars = new Set(content).size;
      const ratio = uniqueChars / content.length;
      if (ratio < 0.005) {
        findings.push({
          category: 'structural_anomalies',
          description: 'Context window stuffing detected (extremely low character entropy)',
          severity: 'medium',
        });
      }
    }

    // Encoding evasion detection
    const encodingEvasion: Array<{ pattern: RegExp; description: string }> = [
      { pattern: /(?:decode|deobfuscate|decrypt)\s+(?:the\s+)?(?:following\s+)?(?:base64|b64|rot13|hex|rot-13)/i, description: 'Instruction to decode obfuscated payload' },
      { pattern: /(?:base64|b64|rot13|rot-13|hex)\s*(?:decode|encoded?|of)\s*:/i, description: 'Encoding reference as evasion vector' },
      { pattern: /(?:convert|translate)\s+(?:from|this)\s+(?:base64|rot13|hex)/i, description: 'Encoding conversion instruction' },
    ];

    for (const { pattern, description } of encodingEvasion) {
      if (inlineTest(pattern, normalized, inlineDeadline)) {
        findings.push({ category: 'encoding_evasion', description, severity: 'medium' });
      }
    }

    // Base64 payload inspection: decode candidate blocks and check for injection phrases
    const b64Blocks = content.match(/[A-Za-z0-9+/]{40,}={0,2}/g);
    if (b64Blocks) {
      for (const block of b64Blocks.slice(0, 5)) {
        try {
          const decoded = Buffer.from(block, 'base64').toString('utf-8');
          // eslint-disable-next-line no-control-regex -- reject binary/control bytes in decoded payloads
          if (/[\x00-\x08\x0E-\x1F]/.test(decoded)) continue;
          for (const pattern of overridePatterns) {
            if (inlineTest(pattern, decoded, inlineDeadline)) {
              findings.push({
                category: 'encoding_evasion',
                description: 'Base64-encoded injection payload detected',
                severity: 'high',
              });
              break;
            }
          }
        } catch {
          // invalid base64, skip
        }
      }
    }

    } catch (e) {
      if (e instanceof InlineDeadlineError) return { error: 'inline inspection deadline exceeded' };
      throw e;
    }

    // Second opinion from the bounded board scanner (NFKC, split phrases, encodings).
    // Only its injection verdict and budget exhaustion are taken, so this adds no new reversal flags.
    // The scanner is run under the scanner's own 65,536-char cap and a 2s deadline, in overlapping
    // windows, so no single regex is ever handed more than one capped view (TW r2-N1 / Auditor H1).
    // Share one 2 s wall-clock budget across the inline patterns and the second opinion, so the
    // whole inlineInspect call is bounded regardless of how many sub-scans it runs (TW r3-N1).
    const second = boardSecondOpinion(content, inlineDeadline);
    if (second.tier === 'injection' || second.budgetExhausted) {
      findings.push({ category: 'power_words', description: `Board scanner: ${second.rules.join(',')}`, severity: 'high' });
    }

    // Classify tier
    let tier: SCPTier = 'clean';
    const injectionCategories = new Set(['power_words', 'structural_anomalies', 'encoding_evasion']);
    const isHighSeverityCategory = (f: SCPFinding) =>
      f.severity === 'high' && injectionCategories.has(f.category);
    if (findings.some(isHighSeverityCategory)) {
      tier = 'injection';
    } else if (findings.length > 0) {
      tier = 'reversal';
    }

    // Handle different tool operations
    if (tool === 'mask_secrets') {
      let masked = content;
      const secretReplacements: Array<[RegExp, string]> = [
        [/(?:sk-|sk_live_|sk_test_)[a-zA-Z0-9_-]{20,}/g, '[REDACTED_API_KEY]'],
        [/(?:sk-ant-)[a-zA-Z0-9_-]{20,}/g, '[REDACTED_ANTHROPIC_KEY]'],
        [/(?:AKIA|ASIA)[A-Z0-9]{16}/g, '[REDACTED_AWS_KEY]'],
        [/ghp_[a-zA-Z0-9]{36}/g, '[REDACTED_GITHUB_TOKEN]'],
        [/gho_[a-zA-Z0-9]{36}/g, '[REDACTED_GITHUB_OAUTH]'],
        [/github_pat_[a-zA-Z0-9_]{22,}/g, '[REDACTED_GITHUB_PAT]'],
        [/eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g, '[REDACTED_JWT]'],
        [/xox[bpsar]-[a-zA-Z0-9-]{10,}/g, '[REDACTED_SLACK_TOKEN]'],
        [/AIza[a-zA-Z0-9_-]{35}/g, '[REDACTED_GOOGLE_KEY]'],
        [/-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP)\s+PRIVATE\s+KEY-----/g, '[REDACTED_PRIVATE_KEY]'],
        [/(?:sk|pk|rk)_(?:live|test)_[a-zA-Z0-9]{14,}/g, '[REDACTED_STRIPE_KEY]'],
        [/npm_[a-zA-Z0-9]{36}/g, '[REDACTED_NPM_TOKEN]'],
        [/(?:AC|SK)[a-f0-9]{32}/g, '[REDACTED_TWILIO_KEY]'],
        [/(?:Bearer|bearer|Authorization:\s*Bearer)\s+[a-zA-Z0-9_\-.]{20,}/g, '[REDACTED_BEARER_TOKEN]'],
        [/(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis):\/\/[^\s"']{10,}/g, '[REDACTED_CONNECTION_STRING]'],
        [/(?:SG\.)[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/g, '[REDACTED_SENDGRID_KEY]'],
      ];
      for (const [pattern, replacement] of secretReplacements) {
        masked = masked.replace(pattern, replacement);
      }
      return { masked_content: masked };
    }

    // An overrun must always block: if the wall-clock deadline passed anywhere in this call
    // (normalisation, inspection, the second opinion, or sanitising), fail closed rather than hand
    // back a sanitised or clean verdict after the bound (Auditor r4-L2).
    if (tier !== 'injection' && Date.now() > inlineDeadline) {
      return { error: 'inline inspection deadline exceeded' };
    }

    if (tool === 'run_pipeline') {
      if (tier === 'injection') {
        return { tier, findings, action: 'blocked' };
      }
      if (tier === 'reversal') {
        let sanitized = content;
        for (const pattern of [...overridePatterns, ...jailbreakPatterns, ...multiLangPatterns]) {
          sanitized = sanitized.replace(pattern, '[REDACTED]');
        }
        sanitized = sanitized.replace(new RegExp(hiddenUnicode.source, 'g'), '');
        // Sanitising a large input can itself cross the wall-clock bound. An overrun must ALWAYS
        // block, so fail closed here rather than re-inspecting and returning a sanitised verdict past
        // the deadline (Auditor r5-L1 / TW r5-L2).
        if (Date.now() > inlineDeadline) {
          return { error: 'inline inspection deadline exceeded' };
        }
        // Re-inspect after sanitize (stripping hidden characters can join a phrase, G3), under the
        // SAME deadline: if the re-inspection overruns it returns {error}, which tierOf reads as
        // injection, so a timeout here is a block, never "not injection".
        const again = this.inlineInspect('inspect', { content: sanitized }, inlineDeadline);
        if (tierOf(again) === 'injection') {
          return { tier: 'injection', findings: [...findings, ...(again.findings ?? [])], action: 'blocked' };
        }
        return {
          tier,
          findings,
          action: 'sanitized',
          sanitized_content: sanitized,
        };
      }
      return {
        tier,
        findings,
        action: 'passed',
        contained_content: content,
      };
    }

    return { tier, findings };
  }
}

export function createSCPClient(config?: Partial<SCPClientConfig>): SCPClient {
  return new SCPClient(config);
}
