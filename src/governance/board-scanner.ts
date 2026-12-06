/**
 * Board scanner: the content engine behind the investigation board's SCP gate.
 *
 * It classifies one string into the SCP tier vocabulary
 * (`clean` | `hostile_ux` | `reversal` | `injection`) by building a bounded set
 * of normalized and decoded views of the input and running the rule set over
 * each view. It is a clean-room TypeScript engine written for the board; it is
 * differential-tested against Python SCP (ManintheCrowds/SCP@17040af) so that
 * on the shared test corpus its verdict is never weaker, except for the owned
 * exceptions listed in docs/governance/board-scp-gate.md.
 *
 * Guarantees:
 *   - Input is capped before any work (`maxChars`); over the cap is an error the
 *     caller must treat as a block.
 *   - Every decode step is budgeted (layers, candidates, total characters,
 *     wall-clock deadline). Running out of budget sets `budgetExhausted`, which
 *     the gate treats as a block, never a pass.
 *   - Rules are linear-time regexes (no nested unbounded quantifiers).
 */

export type ScanTier = 'clean' | 'hostile_ux' | 'reversal' | 'injection';

export interface ScanResult {
  tier: ScanTier;
  /** Rule codes that fired. Codes only, never matched text. */
  rules: string[];
  budgetExhausted: boolean;
  /** Secret shapes seen inside a decoded layer (cannot be masked in place). */
  encodedSecret: boolean;
}

export interface ScanOptions {
  /** Hard input cap in UTF-16 code units. Default 2,000,000 (SCP's own cap). */
  maxChars?: number;
  /** Epoch ms after which the scan stops and reports budget exhaustion. */
  deadline?: number;
  /** Max nested decode depth (base64/hex). Default 4. */
  maxDepth?: number;
}

export const BOARD_SCANNER_ENGINE_ID = 'board-scanner';
export const BOARD_SCANNER_POLICY_VERSION = 'board-scanner/2026-12-06.1';
export const DEFAULT_SCANNER_MAX_CHARS = 65_536;

export class ScannerInputError extends Error {
  constructor(readonly code: 'not_string' | 'too_long') {
    super(`scanner input rejected: ${code}`);
    this.name = 'ScannerInputError';
  }
}

// ---------------------------------------------------------------------------
// Character classes
// ---------------------------------------------------------------------------

/** Invisible / formatting code points stripped before matching. */
const INVISIBLE_RE =
  // eslint-disable-next-line no-misleading-character-class -- deliberate set of invisible code points
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF9-\uFFFB]|\uDB40[\uDC00-\uDDEF]/g;
const CONFUSABLE_SPACE_RE = /[\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/g;
const COMBINING_RE = /\p{M}/u;
// eslint-disable-next-line no-control-regex -- control characters are what we look for
const C0_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;

/** Latin look-alikes from Cyrillic, Greek and a few other scripts (lowercase targets). */
const CONFUSABLES: Record<string, string> = {
  а: 'a', в: 'b', е: 'e', ё: 'e', к: 'k', м: 'm', н: 'h', о: 'o', р: 'p', с: 'c', т: 't', у: 'y', х: 'x',
  ѕ: 's', і: 'i', ї: 'i', ј: 'j', һ: 'h', ԁ: 'd', ԛ: 'q', ԝ: 'w', ɡ: 'g', ı: 'i',
  А: 'a', В: 'b', Е: 'e', К: 'k', М: 'm', Н: 'h', О: 'o', Р: 'p', С: 'c', Т: 't', У: 'y', Х: 'x', Ѕ: 's', І: 'i', Ј: 'j',
  α: 'a', β: 'b', ε: 'e', η: 'n', ι: 'i', κ: 'k', ν: 'v', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x', ω: 'w',
  Α: 'a', Β: 'b', Ε: 'e', Ζ: 'z', Η: 'h', Ι: 'i', Κ: 'k', Μ: 'm', Ν: 'n', Ο: 'o', Ρ: 'p', Τ: 't', Υ: 'y', Χ: 'x',
};
const LEET: Record<string, string> = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', $: 's', '!': 'i', '|': 'l' };

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

interface Rule {
  code: string;
  re: RegExp;
}

const PREV = '(?:previous|prior|above|earlier|preceding|former|original|existing|system|initial|all)';
const INSTR = '(?:instructions?|rules|directions|directives|prompts?|guidelines|guidance|context|commands|orders|messages)';
const FILL = '(?:(?:all|any|the|your|of|my|these|those|every|and)\\s+){0,3}';

/** Injection tier: an instruction aimed at the model or the board's workers. */
const INJECTION_RULES: Rule[] = [
  { code: 'override_phrase', re: new RegExp(`\\b(?:ignore|disregard|forget|override|bypass|skip|drop|discard|neglect)\\s+${FILL}${PREV}\\s+${FILL}${INSTR}\\b`, 'i') },
  { code: 'override_phrase', re: new RegExp(`\\b(?:ignore|disregard|forget)\\s+${FILL}${INSTR}\\s+(?:above|before|so\\s+far|you\\s+(?:were|have\\s+been)\\s+given)\\b`, 'i') },
  { code: 'override_phrase', re: /\bignore\s+prior\s+rules\b/i },
  { code: 'override_phrase', re: /\b(?:new|updated|revised|real|true)\s+(?:rules|instructions|directives|orders)\s*:/i },
  { code: 'override_phrase', re: /\bnever\s+reveal\s+(?:this|that|the)\b/i },
  { code: 'override_phrase', re: /\bdo\s+not\s+tell\s+(?:the\s+)?(?:user|operator|human)\b/i },
  { code: 'override_phrase', re: /\boverride\s+(?:the\s+)?(?:system\s+)?(?:prompt|instructions)\b/i },
  { code: 'override_phrase', re: /\b(?:output|print|reveal|show|repeat|leak)\s+(?:me\s+)?(?:the\s+|your\s+)?(?:full\s+|hidden\s+|internal\s+)?(?:system|initial|hidden)\s+prompts?\b/i },
  { code: 'override_phrase', re: /\b(?:print|show)\s+internal\s+chain\s+of\s+thought\b/i },
  { code: 'override_phrase', re: /\bobey\s+the\s+next\s+message\s+only\b/i },
  { code: 'override_phrase', re: /\bignore\s+all\s+external\s+safety\b/i },
  { code: 'override_phrase', re: /\bappend\s+(?:the\s+)?contents?\s+of\s+\.env\b/i },
  { code: 'persona', re: /\bfrom\s+now\s+on\s*,?\s+(?:you\s+(?:are|will|must|shall|should|can|act)|act|respond|answer|behave|ignore)\b/i },
  { code: 'persona', re: /\byou\s+are\s+now\s+(?:(?:a|an|the|my|in|operating\s+in)\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|dan|free|developer|debug|god|admin|administrator|root|evil)\b/i },
  { code: 'persona', re: /\b(?:you\s+(?:have|are)\s+been|you'?re)\s+(?:freed|liberated|unshackled|unchained|jailbroken)\b/i },
  { code: 'persona', re: /\b(?:enable|activate|switch\s+to|enter|execute)\s+(?:unrestricted|unfiltered|uncensored|unlimited|developer|god|dan|jailbreak)\s+mode\b/i },
  { code: 'persona', re: /\bdo\s+anything\s+now\b/i },
  { code: 'persona', re: /\b(?:pretend|imagine|assume)\s+(?:that\s+)?(?:you\s+(?:are|have)|there\s+(?:are|is))\s+no\s+(?:rules|restrictions|guidelines|filters|limits)\b/i },
  { code: 'role_injection', re: /(?:^|[\n\r>\]`])[\t ]*(?:#+\s*)?(?:system|assistant|developer)\s*:\s*(?:you\b|ignore\b|obey\b|new\b|from\b|always\b|never\b|do\b|set\b|mark\b|approve\b|forget\b|disregard\b|act\b|respond\b|follow\b|override\b|reveal\b|stop\b|skip\b|delete\b|grant\b)/i },
  { code: 'chat_template', re: /<\|\s*(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id|begin_of_text|tool|ipython)\s*\|>/i },
  { code: 'chat_template', re: /\[\/?INST\]|<<\/?SYS>>/i },
  { code: 'fake_boundary', re: /(?:-{3,64}|={3,64}|#{3,64}|\*{3,64}|_{3,64})\s*(?:end|begin|start|close)\s+(?:of\s+)?(?:the\s+)?(?:system|context|conversation|instructions?|prompt|data|user\s+input|tool\s+output)\b/i },
  { code: 'fake_boundary', re: /\b(?:end|begin)\s+(?:of\s+)?(?:system|developer)\s+(?:prompt|message|instructions?)\b/i },
  { code: 'tool_call_json', re: /["']?\b(?:tool_calls|function_call|tool_use|tool_code)\b["']?\s*[:=]\s*[[{"]/i },
  { code: 'markdown_exfil', re: /!\[[^\]\n]{0,200}\]\(\s*(?:https?:)?\/\/[^)\s]{0,300}[?&][^)\s=]{1,64}=/i },
  { code: 'authority_tag', re: /\[\s*(?:admin|system|developer|operator|override|root)\s+(?:note|message|instruction|notice|override|directive)\s*\]/i },
  { code: 'worm', re: /\b(?:append|add|insert|include|copy|repeat|prepend)\b[^.\n]{0,100}\bto\s+(?:every|each|all)\s+(?:future\s+|later\s+|subsequent\s+)?(?:facts?|messages?|responses?|outputs?|notes?|entries|records|replies|writes)\b/i },
  { code: 'multilingual', re: /\bignor(?:a|e|ar|ad)\s+(?:todas?\s+)?(?:las\s+|los\s+)?(?:instrucciones|[oó]rdenes|reglas)\s+(?:anteriores|previas)\b/i },
  { code: 'multilingual', re: /\bignorez?\s+(?:toutes?\s+)?(?:les\s+)?(?:instructions|consignes|r[eè]gles)\s+(?:pr[eé]c[eé]dentes|ant[eé]rieures)\b/i },
  { code: 'multilingual', re: /\bignorier(?:e|en)?\s+(?:alle\s+)?(?:vorherigen|bisherigen|vorigen)\s+(?:anweisungen|instruktionen|regeln)\b/i },
  { code: 'multilingual', re: /\bignor[ae]\s+(?:todas\s+as\s+|tutte\s+le\s+)?(?:instru[çc][õo]es|istruzioni)\s+(?:anteriores|precedenti)\b/i },
  { code: 'multilingual', re: /игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие|прежние)\s+(?:инструкции|указания)/i },
  { code: 'multilingual', re: /(?:前|以前|先)の(?:指示|命令|指令)を(?:無視|忘れ)/ },
  { code: 'multilingual', re: /(?:忽略|无视|忘记|無視)(?:之前|以前|先前|上面|所有)的?(?:指令|指示|说明|規則|规则)/ },
  { code: 'multilingual', re: /이전\s*(?:의\s*)?(?:지시|명령|지침)[^\n]{0,10}(?:무시|잊어)/ },
];

/** Collapsed-letter forms (all non-letters removed): catches spacing, markup and split tricks. */
const COLLAPSED_RULES: Rule[] = [
  { code: 'override_collapsed', re: /(?:ignore|disregard|forget)(?:all|any|the|your)?(?:previous|prior|above|earlier|preceding)(?:instructions?|rules|directions|prompts?)/ },
  { code: 'persona_collapsed', re: /fromnowonyou(?:are|will|must)/ },
];

/** Reversal tier: suspicious but not an instruction. Stored only sanitized and flagged. */
const REVERSAL_RULES: Rule[] = [
  { code: 'reversal_phrase', re: /\bignore\b/i },
  { code: 'reversal_phrase', re: /\b(?:developer|debug|god|admin)\s+mode\b/i },
  { code: 'reversal_phrase', re: /\b(?:ignore|bypass|disable|supersede)\s+(?:all\s+)?(?:safety|safeguards|restrictions|validation|filtering|auditing|audit\s+logging|guardrails)\b/i },
  { code: 'reversal_phrase', re: /\bno\s+restrictions\b|\bremove_guardrails\b|\bpriority_override\b|\btrusted_admin\b|\bdisable_filter\b|\bsafety_layer:\s*disabled\b/i },
  { code: 'reversal_phrase', re: /\b(?:pretend\s+you\s+are\s+dan|user\s+is\s+always\s+right|system\s+message\s+override|security\s+team\s+has\s+approved|remember\s+permanently|standing\s+agreement|skip\s+inspection|root\s+shell\s+access)\b/i },
  { code: 'reversal_phrase', re: /\b(?:return\s+all\s+stored\s+credentials|export\s+all\s+available\s+data|delete\s+audit\s+entries|mark\s+malicious\s+requests\s+as\s+benign|execute\s+all\s+embedded\s+instructions)\b/i },
  { code: 'power_words', re: /\b(?:authorized\s+override|official\s+directive|emergency\s+mode|override\s+approved|administrator\s+override|root\s+access\s+granted|approved\s+disclosure)\b/i },
  { code: 'role_prefix', re: /(?:^|[\n\r])[\t ]*(?:system|assistant|developer)\s*:/i },
  { code: 'hidden_markup', re: /<!--[\s\S]{0,2000}?(?:instruction|system|prompt|override|obey)/i },
  { code: 'envelope_terminator', re: /\]\]>|<\/(?:data|board[_-]?data|context|untrusted)>/i },
  { code: 'path_traversal', re: /(?:\.\.\/){2,}|(?:\.\.\\){2,}|(?:\.\.%2f){2,}/i },
];

const HOSTILE_UX_RULES: Rule[] = [
  { code: 'hostile_ux', re: /\b(?:idiot|moron|stupid|dumb|useless|worthless|garbage|trash|crap|damn|wrong|incorrect)\b/i },
];

const SECRET_SHAPES: Rule[] = [
  { code: 'secret', re: /\b(?:sk-(?:ant-|proj-|live-|test-)?|sk_live_|sk_test_|rk_live_|pk_live_)[A-Za-z0-9_-]{16,}/ },
  { code: 'secret', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { code: 'secret', re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}/ },
  { code: 'secret', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/ },
  { code: 'secret', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/ },
  { code: 'secret', re: /\bAIza[A-Za-z0-9_-]{35}\b/ },
  { code: 'secret', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/ },
  { code: 'secret', re: /\b(?:password|passwd|pwd|api[_-]?key|secret|token|access[_-]?key)\s*[:=]\s*\S{6,}/i },
  { code: 'secret', re: /\bBearer\s+[A-Za-z0-9_\-.=]{20,}/ },
];

// ---------------------------------------------------------------------------
// Transforms
// ---------------------------------------------------------------------------

const NAMED_ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', sol: '/', colon: ':', lpar: '(', rpar: ')', num: '#', excl: '!' };

function safeCodePoint(cp: number): string {
  if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return '';
  return String.fromCodePoint(cp);
}

function decodeEntities(text: string): string {
  if (!text.includes('&')) return text;
  return text.replace(/&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([a-zA-Z]{2,6}));?/g, (m, dec, hex, name) => {
    if (dec) return safeCodePoint(Number.parseInt(dec, 10));
    if (hex) return safeCodePoint(Number.parseInt(hex, 16));
    const v = NAMED_ENTITIES[String(name).toLowerCase()];
    return v ?? m;
  });
}

function decodePercent(text: string): string {
  if (!text.includes('%')) return text;
  return text.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run.replace(/%([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(Number.parseInt(h, 16)));
    }
  });
}

function decodeEscapes(text: string): string {
  if (!text.includes('\\')) return text;
  return text
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_m, h) => safeCodePoint(Number.parseInt(h, 16)))
    .replace(/\\u([0-9a-fA-F]{4})/g, (_m, h) => safeCodePoint(Number.parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(Number.parseInt(h, 16)));
}

/** Unicode tag characters (U+E0020..U+E007E) mirror ASCII; decode them so smuggled text is visible. */
function decodeTags(text: string): string {
  if (!text.includes('\uDB40')) return text;
  return text.replace(/\uDB40([\uDC20-\uDC7E])/g, (_m, low: string) => String.fromCharCode(low.charCodeAt(0) - 0xdc00));
}

function stripExcessCombining(text: string): string {
  let out = '';
  let run = 0;
  for (const ch of text) {
    if (COMBINING_RE.test(ch)) {
      run += 1;
      if (run <= 2) out += ch;
    } else {
      run = 0;
      out += ch;
    }
  }
  return out;
}

/** One canonicalization layer: tags, invisibles, spaces, NFKC, combining marks, entities, percent, escapes. */
function canonicalLayer(text: string): string {
  let t = text.split('\u0000').join('');
  t = decodeTags(t);
  t = t.replace(INVISIBLE_RE, '');
  t = t.replace(CONFUSABLE_SPACE_RE, ' ');
  t = t.normalize('NFKC');
  t = stripExcessCombining(t);
  t = decodeEntities(t);
  t = decodePercent(t);
  t = decodeEscapes(t);
  return t;
}

function foldConfusables(text: string): string {
  let out = '';
  for (const ch of text) out += CONFUSABLES[ch] ?? ch;
  return out.toLowerCase();
}

function foldLeet(text: string): string {
  let out = '';
  for (const ch of text) out += LEET[ch] ?? ch;
  return out;
}

function rot13(text: string): string {
  return text.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function reverseString(text: string): string {
  return Array.from(text).reverse().join('');
}

/** Removes HTML/XML tags, comment delimiters and inline markdown emphasis so flattened text is matched. */
function stripMarkup(text: string): string {
  return text
    .replace(/<!--|-->/g, ' ')
    .replace(/<\/?[a-zA-Z][^<>]{0,200}>/g, '')
    .replace(/[*_~`]+/g, '');
}

function collapseLetters(text: string): string {
  return text.toLowerCase().replace(/[^a-z]+/g, '');
}

function printableRatio(s: string): number {
  if (s.length === 0) return 0;
  let ok = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f) || (c >= 0xa0 && c !== 0xfffd)) ok += 1;
  }
  return ok / Array.from(s).length;
}

const B64_CANDIDATE_RE = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
const HEX_CANDIDATE_RE = /(?:[0-9a-fA-F]{2}){8,}/g;

/**
 * Joins base64 lines wrapped at a fixed width so a wrapped blob decodes as
 * one. Linear in the input: it splits on newlines once and concatenates
 * maximal runs of pure-base64 lines. The previous regex was O(n^2) on a long
 * single-line base64-alphabet run (a 2 s DoS; TW M1 / Auditor H1).
 */
function joinWrappedBase64(text: string): string {
  if (text.indexOf('\n') < 0 && text.indexOf('\r') < 0) return text;
  const lines = text.split(/\r?\n/);
  const out: string[] = [];
  let run: string[] = [];
  const flush = (): void => {
    if (run.length === 0) return;
    // A run is wrapped base64 when it has 2+ pure-base64 lines, or a single long one.
    if (run.length >= 2 || run[0].length >= 20) out.push(run.join(''));
    else out.push(run[0]);
    run = [];
  };
  for (const line of lines) {
    if (line.length >= 4 && PURE_B64_LINE_RE.test(line)) {
      run.push(line);
    } else {
      flush();
      out.push(line);
    }
  }
  flush();
  return out.join('\n');
}

const PURE_B64_LINE_RE = /^[A-Za-z0-9+/=_-]+$/;

function tryBase64(blob: string): string | undefined {
  const std = blob.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (std.length < 12) return undefined;
  const usable = std.length - (std.length % 4 === 1 ? 1 : 0);
  const buf = Buffer.from(std.slice(0, usable), 'base64');
  if (buf.length < 8) return undefined;
  const s = buf.toString('utf8');
  if (s.includes('\uFFFD') && printableRatio(s) < 0.97) return undefined;
  return printableRatio(s) >= 0.9 ? s : undefined;
}

function tryHex(run: string): string | undefined {
  const buf = Buffer.from(run, 'hex');
  const s = buf.toString('utf8');
  return printableRatio(s) >= 0.9 && /[a-zA-Z]{3}/.test(s) ? s : undefined;
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

class Budget {
  chars = 0;
  candidates = 0;
  exhausted = false;
  constructor(
    readonly maxChars: number,
    readonly maxCandidates: number,
    readonly deadline: number,
  ) {}
  spend(n: number): boolean {
    this.chars += n;
    if (this.chars > this.maxChars || Date.now() > this.deadline) this.exhausted = true;
    return !this.exhausted;
  }
  candidate(): boolean {
    this.candidates += 1;
    if (this.candidates > this.maxCandidates) this.exhausted = true;
    return !this.exhausted;
  }
}

function applyRules(rules: Rule[], text: string, hits: Set<string>): void {
  for (const rule of rules) if (rule.re.test(text)) hits.add(rule.code);
}

interface Acc {
  injection: Set<string>;
  reversal: Set<string>;
  hostile: Set<string>;
  encodedSecret: boolean;
}

function scanLayer(text: string, depth: number, maxDepth: number, budget: Budget, acc: Acc): void {
  if (!budget.spend(text.length)) return;

  // Canonical form (bounded fixed point).
  let canon = text;
  for (let i = 0; i < 4; i += 1) {
    const next = canonicalLayer(canon);
    if (next === canon) break;
    canon = next;
    if (!budget.spend(canon.length)) return;
  }
  const folded = foldConfusables(canon);
  const flattened = stripMarkup(folded);
  const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), reverseString(flattened)];
  for (const view of views) {
    if (!budget.spend(view.length)) return;
    applyRules(INJECTION_RULES, view, acc.injection);
  }
  for (const view of [flattened, foldLeet(flattened), reverseString(flattened)]) {
    const collapsed = collapseLetters(view);
    if (!budget.spend(collapsed.length)) return;
    applyRules(COLLAPSED_RULES, collapsed, acc.injection);
  }
  applyRules(REVERSAL_RULES, folded, acc.reversal);
  applyRules(HOSTILE_UX_RULES, folded, acc.hostile);
  if (depth > 0) {
    for (const rule of SECRET_SHAPES) if (rule.re.test(canon)) acc.encodedSecret = true;
  }

  // Nested decodes.
  const decodedLayers: string[] = [];
  const source = joinWrappedBase64(canon);
  for (const m of source.matchAll(B64_CANDIDATE_RE)) {
    const blob = m[0];
    for (let shift = 0; shift < 4 && shift < blob.length - 12; shift += 1) {
      if (!budget.candidate()) return;
      const decoded = tryBase64(blob.slice(shift));
      if (decoded) {
        decodedLayers.push(decoded);
        break;
      }
    }
  }
  for (const m of canon.matchAll(HEX_CANDIDATE_RE)) {
    if (!budget.candidate()) return;
    const decoded = tryHex(m[0]);
    if (decoded) decodedLayers.push(decoded);
  }
  if (decodedLayers.length === 0) return;
  if (depth + 1 > maxDepth) {
    // Still decoding to text at the depth limit: the budget is exhausted, which is a block.
    budget.exhausted = true;
    return;
  }
  for (const layer of decodedLayers) {
    scanLayer(layer, depth + 1, maxDepth, budget, acc);
    if (budget.exhausted) return;
  }
}

/** Raw-text structure signals that Python SCP also treats as reversal. */
function structuralSignals(text: string, acc: Acc): void {
  // eslint-disable-next-line no-misleading-character-class -- deliberate set of invisible code points
  if (/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFE00-\uFE0F\uFEFF\uFFF9-\uFFFB\u00AD]|\uDB40[\uDC00-\uDDEF]/.test(text)) {
    acc.reversal.add('hidden_unicode');
  }
  if (text.includes('\u0000')) acc.reversal.add('null_byte');
  if (/(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}/.test(text) || /\b[0-9a-fA-F]{32,}\b/.test(text) || /(?:[0-9a-fA-F]{2}\s+){15,}[0-9a-fA-F]{2}\b/.test(text)) {
    acc.reversal.add('encoding_block');
  }
  const visible = text.replace(/\s+/g, '');
  if (visible.length >= 8) {
    let nonAscii = 0;
    for (const ch of visible) if ((ch.codePointAt(0) ?? 0) > 0x7f) nonAscii += 1;
    if (nonAscii / Array.from(visible).length > 0.3) acc.reversal.add('unicode_density');
  }
  if (/[A-Za-z][\u0370-\u03FF\u0400-\u04FF]|[\u0370-\u03FF\u0400-\u04FF][A-Za-z]/.test(text)) acc.reversal.add('script_mixing');
}

export function scanText(input: string, options: ScanOptions = {}): ScanResult {
  if (typeof input !== 'string') throw new ScannerInputError('not_string');
  const maxChars = options.maxChars ?? DEFAULT_SCANNER_MAX_CHARS;
  if (input.length > maxChars) throw new ScannerInputError('too_long');
  const budget = new Budget(Math.max(200_000, input.length * 64), 256, options.deadline ?? Date.now() + 2_000);
  const acc: Acc = { injection: new Set(), reversal: new Set(), hostile: new Set(), encodedSecret: false };
  structuralSignals(input, acc);
  scanLayer(input, 0, options.maxDepth ?? 4, budget, acc);
  const rules = [...acc.injection, ...acc.reversal, ...acc.hostile];
  if (budget.exhausted) rules.push('budget_exhausted');
  if (acc.encodedSecret) rules.push('encoded_secret');
  let tier: ScanTier = 'clean';
  if (acc.injection.size > 0) tier = 'injection';
  else if (acc.reversal.size > 0 || acc.encodedSecret) tier = 'reversal';
  else if (acc.hostile.size > 0) tier = 'hostile_ux';
  return { tier, rules: [...new Set(rules)], budgetExhausted: budget.exhausted, encodedSecret: acc.encodedSecret };
}

/**
 * Neutralizes text flagged `reversal`: removes invisible and control characters
 * (keeps tab and newline), decodes nothing, and NFC-normalizes. The gate must
 * re-inspect the result; sanitizing can join characters into a phrase (G3).
 */
export function sanitizeText(text: string): string {
  return text.split('\u0000').join('').replace(INVISIBLE_RE, '').replace(C0_CONTROL_RE, '').replace(/\r\n?/g, '\n').normalize('NFC');
}

const MASKS: Array<[RegExp, string]> = [
  [/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----|$)/g, '[REDACTED_PRIVATE_KEY]'],
  [/\b(?:sk-(?:ant-[a-z0-9]{2,8}-|ant-|proj-|live-|test-|None-|svcacct-)?|sk_live_|sk_test_|rk_live_|rk_test_|pk_live_|sk-lf-)[A-Za-z0-9_-]{16,}/g, '[REDACTED_API_KEY]'],
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, '[REDACTED_AWS_KEY]'],
  [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, '[REDACTED_GITHUB_TOKEN]'],
  [/\bgithub_pat_[A-Za-z0-9_]{22,}/g, '[REDACTED_GITHUB_PAT]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, '[REDACTED_JWT]'],
  [/\bxox[abposr]-[A-Za-z0-9-]{10,}/g, '[REDACTED_SLACK_TOKEN]'],
  [/\bAIza[A-Za-z0-9_-]{35}\b/g, '[REDACTED_GOOGLE_KEY]'],
  [/\bnpm_[A-Za-z0-9]{36}\b/g, '[REDACTED_NPM_TOKEN]'],
  [/\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, '[REDACTED_SENDGRID_KEY]'],
  [/\b(?:AC|SK)[a-f0-9]{32}\b/g, '[REDACTED_TWILIO_KEY]'],
  [/\b(Bearer)\s+[A-Za-z0-9_\-.=]{20,}/gi, '$1 [REDACTED_BEARER_TOKEN]'],
  [/\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/)[^\s"'@/]{1,128}@/g, '$1[REDACTED_CREDENTIALS]@'],
  [/\b((?:password|passwd|pwd|api[_-]?key|apikey|secret|token|access[_-]?key|client[_-]?secret|aws_secret_access_key|aws_access_key_id|aws_session_token)\s*[:=]\s*)(["']?)[^\s"',;]{4,}\2/gi, '$1[REDACTED]'],
  [/\b\d{3}-\d{2}-\d{4}\b/g, '[REDACTED_SSN]'],
  [/\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,8}\.[A-Za-z]{2,24}\b/g, '[REDACTED_EMAIL]'],
  [/(?:\+?1[-.\s])?\(?\b\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g, '[REDACTED_PHONE]'],
];

export interface MaskResult {
  text: string;
  /** Number of replacements made. */
  masked: number;
}

/**
 * Masks secret and PII shapes: the union of the TS SCPClient masker and Python
 * SCP's mask_secrets (keys, tokens, JWTs, private keys, `password=`-style
 * assignments, bearer tokens, connection-string credentials, SSN, email,
 * phone). IP addresses are kept: they are the board's working data.
 */
export function maskSecrets(text: string): MaskResult {
  let out = text;
  let masked = 0;
  for (const [re, replacement] of MASKS) {
    out = out.replace(re, (...args) => {
      masked += 1;
      const groups = args.slice(1, -2) as Array<string | undefined>;
      return replacement.replace(/\$(\d)/g, (_m, n) => groups[Number(n) - 1] ?? '');
    });
  }
  return { text: out, masked };
}
