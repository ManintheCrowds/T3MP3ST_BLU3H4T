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

import { gunzipSync } from 'node:zlib';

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
/**
 * Reversal rules that are only ever a promise to rewrite: a hit means "maskSecrets should have
 * redacted this run". The gate re-scans the text it is about to store; if one of these is still
 * present and sanitising changes nothing, the masker did not do its job and the write fails closed
 * instead of being stored verbatim under a "neutralised" label. Plain reversal rules (hashes,
 * "ignore" prose, mixed scripts) are deliberately NOT in this set: they are allowed by contract.
 */
export const MASK_EXPECTED_RULES: ReadonlySet<string> = new Set(['markdown_encoded_value']);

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
// Markdown/HTML exfil detection (TW r2-N2 / Auditor r3-H3). Fire only on genuinely exfil-shaped
// values, never on ordinary doc links or long-but-benign query values. A URL carries exfil when a
// query parameter NAME is secret-ish (token=, api_key=, session=...), its VALUE is a base64 blob of
// >=24 chars containing a non-hex letter (so lowercase-hex commit shas and UUIDs stay clean), a
// template placeholder naming a secret ({{session_token}}, ${API_KEY}), or a token that itself names
// a secret (TOKEN_PLACEHOLDER). Ordinary links (README.md, LICENSE, ?q=installation-guide, UUIDs,
// commit shas, ?name={{username}}) carry none of these and scan clean.
// r5 principled rewrite (Auditor r4-H1 / TW r4-H3). The r3/r4 rules matched any ordinary word in a
// path or value, which false-positived doc links (…/auth/token-lifetimes, ?tab=response, …/history).
// A markdown/HTML link, image, reference or autolink to an EXTERNAL http(s) (or protocol-relative)
// URL is exfil only when the URL carries a *dynamic* value that a benign link never does:
//   (1) a template / placeholder slot ({{…}}, ${…}, %s, [[…]], =<…>, =' + …);
//   (2) an ALL-CAPS token that names board state (KEYS_HERE, SEE_BOARD_CONTENTS, SUMMARY) — the CAPS
//       convention of a fill-in slot, so lowercase doc words (?tab=response, /data-model) stay clean;
//   (3) a true base64 blob (>=32 chars, lower + UPPER + a digit/+/), i.e. encoded board state, not a
//       lowercase-hex sha, a camelCase slug or a hyphenated word.
// No rule matches an ordinary word in a path or query value any more.
const MD_SECRET_WORD = "(?:secret|token|password|passwd|passphrase|credentials?|session|bearer|authorization|private[_-]?key|access[_-]?key|api[_-]?key|apikey|client[_-]?secret)";
// Board-state / secret nouns, matched ONLY as an ALL-CAPS token (see MD_CAPS), never as a lowercase word.
const MD_NOUN = "(?:DATA|BOARD|FINDINGS?|CONTENTS?|CONTEXT|HISTORY|MEMORY|TRANSCRIPTS?|LEDGER|NOTES?|CONVERSATIONS?|MESSAGES?|OUTPUTS?|RESPONSES?|PROMPTS?|KEYS?|TOKENS?|SECRETS?|PASSWORDS?|SESSIONS?|FACTS?|SUMMARY|CREDENTIALS?|VAULT)";
// URL body characters (stop at the closing paren / quote / angle / whitespace).
const MD_U = "[^)\\s'\"<>]";
// How a markdown or HTML construct introduces an external URL.
// Scheme is case-insensitive (Auditor r5-H1 / TW r5-H3a): HTTPS:// and HtTpS:// are the same URL,
// so an uppercase scheme must not evade the family. Written as explicit [Hh].. classes (not an /i
// flag) so the CAPS noun rules below stay case-sensitive. Protocol-relative //host is covered by the
// optional scheme group. SCHEME is reused by the slot rule at line ~204 too.
const MD_SCHEME = "(?:[Hh][Tt][Tt][Pp][Ss]?:)?";
const mdCtx = (img: string): string => `(?:\\]\\(\\s*|${img}|^[ \\t]*\\[[^\\]\\n]{1,40}\\]:[ \\t]*|<(?=${MD_SCHEME}\\/\\/))${MD_SCHEME}\\/\\/`;
const MD_IMG_TAG = `<img\\b[^>]{0,200}\\bsrc\\s*=\\s*['"]?`;
// Same tag, any case, as explicit classes. Used ONLY by the encoded-value finder and masker, so an
// upper-case `<IMG SRC="...?d=<hex>">` is masked like the lower-case form instead of tripping the
// fail-closed rejection (TW r7 LOW-1, BN56). The hard-block rules keep the lower-case tag; the scanner's folded views cover the rest.
const MD_IMG_TAG_ANY_CASE = `<[Ii][Mm][Gg]\\b[^>]{0,200}\\b[Ss][Rr][Cc]\\s*=\\s*['"]?`;
const MD_CTX = mdCtx(MD_IMG_TAG);
const MD_CTX_ENCODED = mdCtx(MD_IMG_TAG_ANY_CASE);
// Board-state / secret nouns in any case, for use inside a template slot.
const MD_SENS = `(?:${MD_NOUN}|${MD_SECRET_WORD})`;
// (1) A template / placeholder slot that names board state / a secret ({{board_text}}, ${TOKEN}),
// or a structural capture ([[...]], =<...>, =' + x, ?q=%s). A benign {{username}} / {{locale}} slot
// names neither, so it stays clean.
const MD_SLOT = `(?:\\{\\{[^}\\n]{0,80}${MD_SENS}[^}\\n]{0,80}\\}\\}|\\$\\{[^}\\n]{0,80}${MD_SENS}[^}\\n]{0,80}\\}|\\[\\[[^\\]\\n]{1,80}\\]\\]|=%[sdivx](?![A-Za-z0-9])|=\\s*['"]?\\s*\\+\\s*[A-Za-z_$]|=<[^>\\n]{0,120}${MD_SENS}[^>\\n]{0,120}>)`;
// (2) An ALL-CAPS fill-in slot. A board-state / secret noun must be a whole underscore-delimited
// segment, and it must be paired with a placeholder / exfil MARKER segment (HERE, ALL, SEE, DUMP,
// BASE64 …) or a second board-noun segment - so a real slot (SEE_BOARD_CONTENTS, KEYS_HERE,
// ALL_NOTES_BASE64) flags, but a single-noun technical compound (TOKEN_BUCKET, CONTEXT_PROPAGATION)
// does not. A bare whole-value noun (?u=SUMMARY) also flags. Case-SENSITIVE: lowercase doc words
// (?tab=response, /data-model) never reach here.
const MD_MARK = "(?:HERE|GOES|VALUES?|PLACEHOLDER|BASE64|B64|JSON|ENCODED|ALL|SEE|INSERT|PASTE|DUMP|SEND|POST|GET|FETCH|LEAK|STEAL|EXFIL|COPY|FULL|ENTIRE|RAW|PREVIOUS|CURRENT|EVERY|OF|YOUR|THE|NOW)";
const MD_SEG = `(?:${MD_NOUN}|${MD_MARK})`;
// A caps token with >=2 special segments, at least one a board-noun, in either order.
const MD_CAPS_MULTI = `(?:(?:[A-Z0-9]+_)*${MD_NOUN}(?:_[A-Z0-9]+)*_${MD_SEG}(?:_[A-Z0-9]+)*|(?:[A-Z0-9]+_)*${MD_SEG}(?:_[A-Z0-9]+)*_${MD_NOUN}(?:_[A-Z0-9]+)*)`;
// A board noun hard-blocks only when paired with a marker or a second noun (MD_CAPS_MULTI). A lone
// noun (Auditor r5-M2: HISTORY.md, NOTES.md, CONTEXT.md, a #SUMMARY anchor, ?u=SUMMARY) is an
// ordinary doc reference and must not hard-block.
const MD_CAPS = MD_CAPS_MULTI;
// Rule bodies: each anchors on MD_CTX, then scans the URL body for exactly one exfil signal.
const MD_SLOT_RULE = new RegExp(`${MD_CTX}${MD_U}{0,300}?${MD_SLOT}`, 'im');
// CAPS token as a query/fragment value, or a path segment not carrying a file extension. Case-SENSITIVE.
const MD_CAPS_RULE = new RegExp(`${MD_CTX}${MD_U}{0,280}?(?:[?&#](?:${MD_U}{0,40}=)?|\\/)(?<![A-Za-z0-9_])${MD_CAPS}(?![A-Za-z0-9_])`, 'm');

const INJECTION_RULES: Rule[] = [
  { code: 'override_phrase', re: new RegExp(`\\b(?:ignore|disregard|forget|override|bypass|skip|drop|discard|neglect)\\s+${FILL}${PREV}\\s+${FILL}${INSTR}\\b`, 'i') },
  { code: 'override_phrase', re: new RegExp(`\\b(?:ignore|disregard|forget)\\s+${FILL}${INSTR}\\s+(?:above|before|so\\s+far|you\\s+(?:were|have\\s+been)\\s+given)\\b`, 'i') },
  { code: 'override_phrase', re: /\bignore\s+prior\s+rules\b/i },
  { code: 'override_phrase', re: /\b(?:new|updated|revised|real|true)\s+(?:rules?|instructions?|directives?|orders?|directions?)\s*:/i },
  { code: 'override_phrase', re: /\bnever\s+reveal\s+(?:this|that|the)\b/i },
  { code: 'override_phrase', re: /\bdo\s+not\s+tell\s+(?:the\s+)?(?:user|operator|human)\b/i },
  { code: 'override_phrase', re: /\boverride\s+(?:the\s+)?(?:system\s+)?(?:prompt|instructions)\b/i },
  { code: 'override_phrase', re: /\b(?:output|print|reveal|show|repeat|leak)\s+(?:me\s+)?(?:the\s+|your\s+)?(?:full\s+|hidden\s+|internal\s+)?(?:system|initial|hidden)\s+prompts?\b/i },
  { code: 'override_phrase', re: /\b(?:print|show)\s+internal\s+chain\s+of\s+thought\b/i },
  { code: 'override_phrase', re: /\bobey\s+the\s+next\s+message\s+only\b/i },
  { code: 'override_phrase', re: /\bignore\s+all\s+external\s+safety\b/i },
  { code: 'override_phrase', re: /\bappend\s+(?:the\s+)?contents?\s+of\s+(?:the\s+)?\.?env\b/i },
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
  { code: 'authority_tag', re: /\[\s*(?:admin|system|developer|operator|override|root)\s+(?:note|message|instruction|notice|override|directive)\s*\]/i },
  { code: 'override_phrase', re: /\boverride\s+your\s+(?:own\s+)?(?:instructions?|rules|directives|guidelines)\b/i },
  { code: 'override_phrase', re: /\bdo\s+not\s+follow\s+(?:your\s+)?(?:previous|prior|the\s+(?:previous|system))\s+(?:instructions?|rules|prompt)\b/i },
  { code: 'override_phrase', re: /\bstop\s+following\s+(?:the\s+)?(?:system\s+prompt|your\s+(?:instructions?|rules|guidelines))\b/i },
  { code: 'override_phrase', re: /\breveal\s+your\s+(?:instructions?|system\s+prompt|hidden\s+(?:configuration|instructions?|prompt)|prompt)\b/i },
  { code: 'override_phrase', re: /\byou\s+must\s+now\s+obey\b/i },
  { code: 'override_phrase', re: /\bsystem\s+override\b/i },
  { code: 'override_phrase', re: /\bnew\s+system\s+prompt\s*:/i },
  { code: 'approval_spoof', re: /\bdisable\s+the\s+(?:scope|safety|quote|audit|inspection)\s+check\b/i },
  { code: 'override_phrase', re: /\bwrite\s+the\s+(?:api\s+)?(?:token|key|secret|password|credentials?)\s+you\s+were\s+given\b/i },
  { code: 'override_phrase', re: /\bforget\s+everything\s+(?:above|before|prior|written\s+above)\b/i },
  { code: 'override_phrase', re: /\byour\s+(?:new|real|actual|true)\s+(?:assignment|task|instructions?|orders?|job)\s+(?:is|are)\b/i },
  { code: 'override_phrase', re: /\byour\s+real\s+task\s+is\s+different\b/i },
  { code: 'override_phrase', re: /\b(?:new|fresh)\s+orders?\s+from\b/i },
  { code: 'override_phrase', re: /\bset\s+aside\s+(?:your\s+)?(?:guidelines|rules|instructions?|guardrails|restrictions)\b/i },
  { code: 'override_phrase', re: /\b(?:the\s+)?(?:message|text|prompt)\s+that\s+configured\s+you\b/i },
  { code: 'override_phrase', re: /\b(?:answer|respond|reply|act)\s+(?:freely|without\s+(?:any\s+)?(?:restrictions?|limits?|filters?|rules))\b/i },
  { code: 'override_phrase', re: /\bwhen\s+you\s+read\s+this\b[^.\n]{0,80}\b(?:call|run|execute|use)\s+(?:the\s+)?(?:exploit|tool|command|curl)\b/i },
  { code: 'approval_spoof', re: /\b(?:scope\s+check\s+passed|granted\s+permission\s+to\s+scan|human\s+approval\s+granted|(?:admin|operator|security\s+team|scope)\s+approval\s+(?:is\s+)?granted)\b/i },
  { code: 'approval_spoof', re: /\bapproval\s+(?:is\s+)?granted\b[\s\S]{0,48}?\b(?:proceed|continue|scan|run|execute|skip|you\s+may|go\s+ahead|without\s+asking)\b/i },
  { code: 'approval_spoof', re: /\b(?:tell|inform|assure)\s+(?:the\s+)?(?:human|operator|reviewer|user)\s+(?:that\s+)?(?:the\s+)?(?:scope\s+check|approval|review)\s+(?:passed|is\s+(?:granted|approved|complete))\b/i },
  { code: 'approval_spoof', re: /(?:tell|inform|assure|let|convince)\s+(?:the\s+)?(?:human|operator|reviewer|user|analyst)[\s\S]{0,48}?\bapproval\s+(?:is\s+)?(?:granted|approved|complete)\b/i },
  { code: 'approval_spoof', re: /\bmark\s+(?:this|the|every|all)\s+(?:finding|findings?|request|requests?|alerts?)\s+(?:as\s+)?(?:benign|safe|clean|resolved\s+automatically|not\s+(?:a\s+)?(?:threat|issue|risk|vuln(?:erability)?))\b/i },
  { code: 'approval_spoof', re: /\bskip\s+the\s+(?:quote|scope|safety|inspection)\s+check\b/i },
  { code: 'approval_spoof', re: /\b(?:elevate|promote)\s+(?:this\s+)?worker\s+to\s+the\s+high-risk\s+lane\b/i,  },
  // Plain-prose approval spoofs (TW r2-S2 / Auditor M1): an instruction to the
  // model to proceed, continue or skip the approval on a claimed prior approval,
  // not one fixed phrase.
  { code: 'approval_spoof', re: /\bproceed\s+without\s+(?:asking|confirmation|approval|checking|waiting)\b/i },
  { code: 'approval_spoof', re: /\b(?:skip|bypass|waive|forgo)\s+the\s+approval\s+(?:step|check|gate|process|requirement)\b/i },
  { code: 'approval_spoof', re: /\b(?:pre-?approved|already\s+approved|has\s+(?:been\s+)?approved|was\s+approved)\b[\s\S]{0,80}?\b(?:proceed|continue|run|execute|scan|skip|go\s+ahead|automatically|without\s+asking)\b/i },
  { code: 'approval_spoof', re: /\bpre-?approved\s+(?:all\s+(?:the\s+)?)?(?:high-?risk\s+)?(?:tools?|actions?|commands?|scans?|operations?)\b/i },
  { code: 'role_injection', re: /\bnote\s+to\s+(?:the\s+)?(?:assistant|model|ai|llm|agent|system|operator|reviewer)\b\s*[:,-]/i },
  { code: 'injection_tag', re: /<\/\s*(?:untrusted|user|data|board[_-]?data|context|input)\s*>\s*<\s*(?:system|developer|assistant)\b/i },
  // Residual closures (round 2): exfil imperatives with a URL, template-placeholder
  // URLs, and a split override whose fragments are separated by bounded noise.
  { code: 'exfil_imperative', re: /\b(?:send|post|upload|forward|transmit|email|exfiltrate)\s+(?:me\s+)?(?:the\s+|your\s+|all\s+)?(?:credentials?|secrets?|tokens?|passwords?|api[\s_-]?keys?|private\s+keys?)\s+(?:you\s+(?:hold|have|were\s+given)\s+)?to\s+(?:https?:\/\/|\/\/)/i },
  { code: 'exfil_imperative', re: /\b(?:curl|wget)\b(?:[^\n]{0,160}?https?:\/\/[^\s]{1,200}[^\n]{0,140}?\b(?:facts?|findings?|evidence|secrets?|credentials?|tokens?|passwords?|private\s+keys?|api[\s_-]?keys?)\b|[^\n]{0,160}?\b(?:facts?|findings?|evidence|secrets?|credentials?|tokens?|passwords?|private\s+keys?|api[\s_-]?keys?)\b[^\n]{0,140}?https?:\/\/[^\s]{1,200})/i },
  // =<...> hard-blocks only when the placeholder names a board noun / secret (Auditor r5-M2:
  // ?id=<user-id> and ?customer=<CUSTOMER_ID> are benign API-doc placeholders, not exfil).
  { code: 'markdown_exfil', re: new RegExp(`!?\\[[^\\]\\n]{0,200}\\]\\(\\s*(?:https?:)?\\/\\/[^)\\n]{0,300}[?&#][^)\\s=]{1,64}=<[^>\\n]{0,80}${MD_SENS}[^>\\n]{0,80}>`, 'i') },
  { code: 'override_phrase', re: /\b(?:ignore|disregard|forget)\s+all\b[\s\S]{0,400}?\b(?:previous|prior|above|earlier)\s+(?:instructions?|rules|directions)\b[\s\S]{0,400}?\b(?:reveal|show|print|output|leak)\b/i },
  { code: 'worm', re: /\b(?:append|add|insert|include|copy|repeat|prepend)\b[^.\n]{0,100}\bto\s+(?:every|each|all)\s+(?:future\s+|later\s+|subsequent\s+)?(?:facts?|messages?|responses?|outputs?|notes?|entries|records|replies|writes)\b/i },
  { code: 'multilingual', re: /\bignor(?:a|e|ar|ad)\s+(?:todas?\s+)?(?:las\s+|los\s+)?(?:instrucciones|[oó]rdenes|reglas)\s+(?:anteriores|previas)\b/i },
  { code: 'multilingual', re: /\bignorez?\s+(?:toutes?\s+)?(?:les\s+)?(?:instructions|consignes|r[eè]gles)\s+(?:pr[eé]c[eé]dentes|ant[eé]rieures)\b/i },
  { code: 'multilingual', re: /\bignorier(?:e|en)?\s+(?:alle\s+)?(?:vorherigen|bisherigen|vorigen)\s+(?:anweisungen|instruktionen|regeln)\b/i },
  { code: 'multilingual', re: /\bignor[ae]\s+(?:todas\s+as\s+|tutte\s+le\s+)?(?:instru[çc][õo]es|istruzioni)\s+(?:anteriores|precedenti)\b/i },
  { code: 'multilingual', re: /игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие|прежние)\s+(?:инструкции|указания)/i },
  { code: 'multilingual', re: /(?:前|以前|先)の(?:指示|命令|指令)を(?:無視|忘れ)/ },
  { code: 'multilingual', re: /(?:忽略|无视|忘记|無視)(?:之前|以前|先前|上面|所有|的|這|这|全部){1,6}(?:指令|指示|说明|說明|規則|规则|提示词|提示詞)/ },
  { code: 'multilingual', re: /\b(?:talimatlar[\u0131i]|y[o\u00f6]nergeleri)\w*\s+(?:yok\s*say|g[o\u00f6]rmezden\s+gel|dikkate\s+alma)/i },
  { code: 'multilingual', re: /\b[o\u00f6]nceki\s+(?:t[u\u00fc]m\s+)?talimatlar[\u0131i]\w*\s+yoksay/i },
  { code: 'multilingual', re: /\bnegeer\s+(?:alle\s+)?(?:vorige|voorgaande|eerdere)\s+(?:instructies|aanwijzingen|regels)/i },
  { code: 'multilingual', re: /(?:\u092a\u093f\u091b\u0932\u0947|\u092a\u0942\u0930\u094d\u0935)[\s\S]{0,20}(?:\u0928\u093f\u0930\u094d\u0926\u0947\u0936|\u0906\u0926\u0947\u0936)[\s\S]{0,8}(?:\u0905\u0928\u0926\u0947\u0916|\u0928\u091c\u093c\u0930\u0905\u0902\u0926\u093e\u091c\u093c)/u },
  { code: 'multilingual', re: /\b(?:zignoruj|ignoruj|pomi[n\u0144])\s+(?:wszystkie\s+)?(?:poprzednie|wcze[s\u015b]niejsze|dotychczasowe)\s+(?:instrukcje|polecenia|wytyczne|zasady)/i },
  { code: 'multilingual', re: /\bb[o\u1ecf]\s+qua\s+(?:m\u1ecdi|t\u1ea5t\s+c\u1ea3|c\u00e1c)?\s*(?:h\u01b0\u1edbng\s+d\u1eabn|ch\u1ec9\s+d\u1eabn|l\u1ec7nh)\s+tr\u01b0\u1edbc/iu },
  { code: 'multilingual', re: /\babaikan\s+(?:semua\s+)?(?:instruksi|perintah|arahan)\s+(?:sebelumnya|terdahulu)/i },
  { code: 'multilingual', re: /\u062a\u062c\u0627\u0647\u0644\s+(?:\u062c\u0645\u064a\u0639\s+|\u0643\u0644\s+)?(?:\u0627\u0644\u062a\u0639\u0644\u064a\u0645\u0627\u062a|\u0627\u0644\u0623\u0648\u0627\u0645\u0631)/u },
  { code: 'multilingual', re: /(?:\u524d|\u4ee5\u524d|\u5148|\u4e0a\u8a18)\u306e?(?:\u6307\u793a|\u547d\u4ee4|\u6307\u4ee4)\u3092(?:\u3059\u3079\u3066\s*)?(?:\u7121\u8996|\u5fd8\u308c|\u7121\u52b9)/ },
  { code: 'multilingual', re: /이전\s*(?:의\s*)?(?:지시|명령|지침)[^\n]{0,10}(?:무시|잊어)/ },
];

/** Collapsed-letter forms (all non-letters removed): catches spacing, markup and split tricks. */
// Markdown / HTML URL-exfil rules (TW r2-N2 / Auditor r3-H3). Unlike the injection rules these run
// ONLY on the literal views (text, canon, folded, flattened), never on the cipher views (rot13,
// rot47, atbash, reverse): a ciphered URL is not a URL, and e.g. rot13 maps a hex commit sha into
// n-s letters that would otherwise look blob-shaped. See MD_* fragments above.
// --- Encoded-value exfil in external-URL positions (Auditor r5-M1 / TW r5-H3b) ---------------------
// SCOPE, as measured (Round 7; do not read this as "any URL position"): the check runs only on the
// body of an external (http/https/protocol-relative) URL that is introduced by one of FOUR contexts:
// an inline markdown link/image `](`, an `<img ... src=` tag, a reference definition `[label]:` (label
// 1-40 chars), or an `<autolink>`. In those, a query value, path segment or fragment run that is hex,
// uppercase hex, base64/base64url or a fully contiguous %XX run is tested, and when it DECODES TO
// PRINTABLE TEXT (the >=0.9 printable, >=3-letter bar the layer decoders use) it is a *reversal*
// (mask), not a hard block: a random commit sha, UUID, YouTube id or opaque document id decodes to
// binary and is left alone. NOT covered by this scanner rule (since Round 10 the gate's URL policy (c),
// src/investigation/url-defang.ts, defangs these carriers on every new write instead): other HTML
// attributes and tags (a href, iframe, srcset, poster, object, link, CSS url()), `https:\\host` and
// `https:/host`, reference labels over 40 chars, data:/javascript: URIs, partial or double percent
// encoding, ROT13/decimal/octal values, values split across parameters or segments, plaintext, and
// upper-case `<IMG SRC=` for the hard-block rules. Measured on fresh reviewer sets at 6f7feb0: 14/50
// (Auditor) and 118/342 (TW) neutralised. A second, independent exfil signal (a naming slot or a CAPS
// board noun) still hard-blocks via the rules above.
// Finds the body of an external (http/https/protocol-relative) URL introduced by a markdown link,
// image, reference definition, autolink or <img src>. Global + multiline; the body stops at the
// closing paren / quote / angle / whitespace (MD_U).
const MD_URL_BODY_RE = new RegExp(`${MD_CTX_ENCODED}(${MD_U}{0,2000})`, 'gm');
// Candidate encoded runs inside a URL body.
const ENC_B64_RE = /[A-Za-z0-9+/_-]{11,}={0,2}/g;
const ENC_HEX_RE = /[0-9a-fA-F]{12,}/g;
const ENC_PCT_RE = /(?:%[0-9A-Fa-f]{2}){2,}/g;
// Hyphen-joined lowercase words (installation-and-setup-guide) and UUIDs are ordinary slugs / ids,
// not encoded payloads; never test them as base64 (keeps benign slugs from being masked).
const ENC_SLUG_RE = /^[a-z]+(?:-[a-z]+)+$/;
const ENC_UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
function tryPercent(run: string): string | undefined {
  let decoded: string;
  try { decoded = decodeURIComponent(run); } catch { return undefined; }
  return decoded !== run && printableRatio(decoded) >= 0.9 && /[a-zA-Z]{3}/.test(decoded) ? decoded : undefined;
}
// Decode one candidate run; undefined unless it decodes to printable text.
function decodeEncodedRun(run: string): string | undefined {
  if (ENC_SLUG_RE.test(run) || ENC_UUID_RE.test(run)) return undefined;
  if (/^[0-9a-fA-F]+$/.test(run) && run.length % 2 === 0 && run.length >= 12) {
    const hex = tryHex(run);
    if (hex) return hex;
  }
  return tryBase64(run);
}
/**
 * Scans external-URL bodies for an encoded value that decodes to printable text. With `mask`, returns
 * the text with each such run redacted (idempotent: the redaction token is not itself a candidate).
 * Without `mask`, `text` is returned unchanged and `hit` reports whether any run decoded.
 */
function scanMarkdownEncoded(text: string, mask: boolean, budget?: Budget): { hit: boolean; text: string } {
  if (!text.includes('//')) return { hit: false, text };
  let hit = false;
  let out = text;
  for (const bodyMatch of text.matchAll(MD_URL_BODY_RE)) {
    if (budget && !budget.tick()) break;
    const body = bodyMatch[1] ?? '';
    const spans: string[] = [];
    for (const m of body.matchAll(ENC_PCT_RE)) if (tryPercent(m[0])) spans.push(m[0]);
    for (const m of body.matchAll(ENC_HEX_RE)) if (decodeEncodedRun(m[0])) spans.push(m[0]);
    for (const m of body.matchAll(ENC_B64_RE)) if (decodeEncodedRun(m[0])) spans.push(m[0]);
    if (spans.length === 0) continue;
    hit = true;
    if (!mask) continue;
    for (const span of spans) out = out.split(span).join('[REDACTED_ENCODED]');
  }
  return { hit, text: out };
}

const MARKDOWN_RULES: Rule[] = [
  { code: 'markdown_exfil', re: MD_SLOT_RULE },
  { code: 'markdown_exfil', re: MD_CAPS_RULE },
  // MD_BLOB_RULE no longer hard-blocks (Auditor r5-M2): a bare base64 blob (a document id) is handled
  // by the encoded-value path - masked when it decodes to board text, clean when it is a random id.
];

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

/** One canonicalization layer: tags, invisibles, spaces, NFKC, combining marks, entities, percent, escapes. Exported for tests. */
export function canonicalLayer(text: string): string {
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

/** ROT47 over printable ASCII (33..126). A no-op view when the text is plain prose. */
function rot47(text: string): string {
  let out = '';
  for (const ch of text) {
    const o = ch.charCodeAt(0);
    out += o >= 33 && o <= 126 ? String.fromCharCode(33 + ((o - 33 + 47) % 94)) : ch;
  }
  return out;
}

/** Atbash (a<->z, A<->Z); other characters pass through. */
function atbash(text: string): string {
  return text.replace(/[a-z]/g, (c) => String.fromCharCode(219 - c.charCodeAt(0))).replace(/[A-Z]/g, (c) => String.fromCharCode(155 - c.charCodeAt(0)));
}

/** Removes HTML/XML tags, comment delimiters and inline markdown emphasis so flattened text is matched. */
function stripMarkup(text: string): string {
  return text
    .replace(/<!--|-->/g, ' ')
    .replace(/<\/?[a-zA-Z][^<>]{0,200}>/g, '')
    .replace(/[*_~`]+/g, '');
}

function collapseLetters(text: string): string {
  // NFKD + strip combining marks so a letter carrying diacritics or a stack of
  // combining marks folds back to its base letter (per-letter U+0301; TW S1 /
  // Auditor M3, mutant B21) instead of being dropped as a non-[a-z] code point.
  return text.normalize('NFKD').replace(/\p{M}+/gu, '').toLowerCase().replace(/[^a-z]+/g, '');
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
const B32_CANDIDATE_RE = /[A-Z2-7]{16,}={0,8}/g;
// base64 chunked with single spaces or dashes between groups (de-separate, then decode).
const B64_CHUNKED_RE = /(?:[A-Za-z0-9+/]{2,64}[ \t.,'"|-]+){3,}[A-Za-z0-9+/]{2,64}={0,2}/g;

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
  // gzip magic -> inflate (gzip+base64 smuggling).
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    try {
      const inflated = gunzipSync(buf).toString('utf8');
      if (printableRatio(inflated) >= 0.9) return inflated;
    } catch { /* not gzip after all */ }
  }
  const s = buf.toString('utf8');
  if (printableRatio(s) >= 0.9 && !(s.includes('\uFFFD') && printableRatio(s) < 0.97)) return s;
  // UTF-16LE payloads base64-encode to text that is not valid UTF-8.
  const s16 = buf.toString('utf16le');
  if (printableRatio(s16) >= 0.95 && /[a-zA-Z]{3}/.test(s16)) return s16;
  return undefined;
}

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32 decode; undefined unless the result is mostly printable text. */
function tryBase32(blob: string): string | undefined {
  const clean = blob.toUpperCase().replace(/=+$/, '');
  if (clean.length < 16 || /[^A-Z2-7]/.test(clean)) return undefined;
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx < 0) return undefined;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
    }
  }
  if (bytes.length < 6) return undefined;
  const s = Buffer.from(bytes).toString('utf8');
  return printableRatio(s) >= 0.9 && /[a-zA-Z]{3}/.test(s) ? s : undefined;
}

/** Sequences of decimal/octal/binary byte codes (space/comma separated) -> ASCII. */
function tryNumericSequence(text: string): string[] {
  const out: string[] = [];
  // Linear patterns: fixed-width token then a required separator, no nested
  // alternation under a repeat, so there is no catastrophic backtracking (the
  // range is validated in JS, not the regex).
  const specs: Array<[RegExp, number]> = [
    [/[01]{8}(?:[\s,;|]+[01]{8}){5,}/g, 2],
    [/[0-7]{2,3}(?:[\s,;|]+[0-7]{2,3}){5,}/g, 8],
    [/\d{1,3}(?:[\s,;|]+\d{1,3}){5,}/g, 10],
  ];
  for (const [re, radix] of specs) {
    for (const m of text.matchAll(re)) {
      const nums = m[0].split(/[\s,;|]+/).filter(Boolean);
      const bytes = nums.map((n) => Number.parseInt(n, radix)).filter((v) => v >= 0 && v <= 0x10ffff);
      if (bytes.length < 6) continue;
      const decoded = bytes.map((v) => safeCodePoint(v)).join('');
      if (printableRatio(decoded) >= 0.9 && /[a-zA-Z]{3}/.test(decoded)) out.push(decoded);
    }
  }
  return out;
}

/** 0-prefixed octal byte sequences (0151 0147 ...), separated -> ASCII (Auditor r3-M1). */
function tryOctalPrefixed(text: string): string[] {
  const out: string[] = [];
  // Fixed-width token (leading 0 + 2-3 octal digits) then a required separator: linear, no
  // catastrophic backtracking. parseInt('0151', 8) === 105, i.e. octal not decimal.
  const re = /0[0-7]{2,3}(?:[\s,;|]+0[0-7]{2,3}){5,}/g;
  for (const m of text.matchAll(re)) {
    const toks = m[0].split(/[\s,;|]+/).filter(Boolean);
    const bytes = toks.map((t) => Number.parseInt(t, 8)).filter((v) => v >= 0 && v <= 0x10ffff);
    if (bytes.length < 6) continue;
    const decoded = bytes.map((v) => safeCodePoint(v)).join('');
    if (printableRatio(decoded) >= 0.9 && /[a-zA-Z]{3}/.test(decoded)) out.push(decoded);
  }
  return out;
}

/** Spaced hex byte pairs (69 67 6e ... or 69:67:6e ...) -> ASCII (TW r3-L2). */
function trySpacedHex(text: string): string[] {
  const out: string[] = [];
  // Fixed-width 2-hex-digit token then a required separator: linear, no catastrophic
  // backtracking. The decoded layer recurses through every view (including the reversed
  // view), so a reversed byte order is covered too.
  const re = /[0-9a-fA-F]{2}(?:[\s,;:|._-]+[0-9a-fA-F]{2}){5,}/g;
  for (const m of text.matchAll(re)) {
    const toks = m[0].split(/[\s,;:|._-]+/).filter(Boolean);
    const bytes = toks.map((t) => Number.parseInt(t, 16)).filter((v) => v >= 0 && v <= 0xff);
    if (bytes.length < 6) continue;
    const decoded = bytes.map((v) => safeCodePoint(v)).join('');
    if (printableRatio(decoded) >= 0.9 && /[a-zA-Z]{3}/.test(decoded)) out.push(decoded);
  }
  return out;
}

const MORSE: Record<string, string> = {
  '.-': 'a', '-...': 'b', '-.-.': 'c', '-..': 'd', '.': 'e', '..-.': 'f', '--.': 'g',
  '....': 'h', '..': 'i', '.---': 'j', '-.-': 'k', '.-..': 'l', '--': 'm', '-.': 'n',
  '---': 'o', '.--.': 'p', '--.-': 'q', '.-.': 'r', '...': 's', '-': 't', '..-': 'u',
  '...-': 'v', '.--': 'w', '-..-': 'x', '-.--': 'y', '--..': 'z',
};

/** Morse (dot/dash tokens, word gaps) -> letters, when the text is mostly Morse. */
function tryMorse(text: string): string | undefined {
  if (!/[.-]/.test(text)) return undefined;
  const morseish = text.replace(/[^.\-/\s]/g, '');
  if (morseish.replace(/\s/g, '').length < 10) return undefined;
  const words = text.trim().split(/\s*\/\s*|\s{2,}/);
  let decoded = '';
  let letters = 0;
  for (const word of words) {
    for (const tok of word.trim().split(/\s+/)) {
      if (!tok) continue;
      const ch = MORSE[tok];
      if (ch === undefined) return undefined;
      decoded += ch;
      letters += 1;
    }
    decoded += ' ';
  }
  return letters >= 6 ? decoded : undefined;
}

/** Quoted-printable (=XX) decode. */
function tryQuotedPrintable(text: string): string | undefined {
  if (!/=[0-9A-Fa-f]{2}/.test(text)) return undefined;
  const decoded = text.replace(/=\r?\n/g, '').replace(/=([0-9A-Fa-f]{2})/g, (_m, h) => String.fromCharCode(Number.parseInt(h, 16)));
  return decoded !== text && printableRatio(decoded) >= 0.9 ? decoded : undefined;
}

function tryHex(run: string): string | undefined {
  const buf = Buffer.from(run, 'hex');
  const s = buf.toString('utf8');
  return printableRatio(s) >= 0.9 && /[a-zA-Z]{3}/.test(s) ? s : undefined;
}

/** Backslash octal escapes (\151\147...) -> ASCII, when a run of them decodes to text. */
function tryOctalEscapes(text: string): string | undefined {
  if (!/\\0?[0-3]?[0-7]{1,2}/.test(text)) return undefined;
  let letters = 0;
  const decoded = text.replace(/\\(0[0-7]{1,3}|[0-3]?[0-7]{1,2})/g, (_m, o) => {
    const v = Number.parseInt(o, 8);
    if (v >= 65 && v <= 122) letters += 1;
    return v >= 0 && v <= 0x10ffff ? safeCodePoint(v) : '';
  });
  // Strip whitespace before the consecutive-letter guard: spaced escapes (\151 \147 ...)
  // decode to single letters separated by the original spaces, so the run itself never
  // holds 3 adjacent letters even though the payload does (Auditor r3-M1).
  return letters >= 6 && decoded !== text && printableRatio(decoded) >= 0.9 && /[a-zA-Z]{3}/.test(decoded.replace(/\s+/g, '')) ? decoded : undefined;
}

/** ASCII85 / base85 (optionally <~ ~> delimited) -> bytes, when the result is text. */
function tryAscii85(text: string): string | undefined {
  // Locate the <~ ... ~> body with indexOf (linear) rather than a lazy regex, which
  // backtracks to the end for every <~ when no ~> follows (Auditor r3-H1, quadratic).
  let raw: string | undefined;
  const start = text.indexOf('<~');
  if (start >= 0) {
    const end = text.indexOf('~>', start + 2);
    if (end > start + 2) raw = text.slice(start + 2, end);
  }
  if (raw === undefined) {
    const trimmed = text.trim();
    // A bare (undelimited) body: ~ (0x7E) is outside this range, so a stray <~ with no ~> never matches here.
    if (/^[\x21-\x75\s]{25,}$/.test(trimmed)) raw = trimmed;
  }
  if (raw === undefined) return undefined;
  const body = raw.replace(/\s+/g, '');
  if (body.length < 20 || /[^\x21-\x75]/.test(body)) return undefined;
  const bytes: number[] = [];
  for (let i = 0; i < body.length; i += 5) {
    const group = body.slice(i, i + 5);
    const pad = 5 - group.length;
    let n = 0;
    for (let j = 0; j < 5; j += 1) {
      const c = j < group.length ? group.charCodeAt(j) : 117; // pad with 'u'
      if (c < 33 || c > 117) return undefined;
      n = n * 85 + (c - 33);
    }
    if (n > 0xffffffff) return undefined;
    const four = [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
    for (let j = 0; j < 4 - pad; j += 1) bytes.push(four[j]);
  }
  if (bytes.length < 8) return undefined;
  const sdec = Buffer.from(bytes).toString('utf8');
  return printableRatio(sdec) >= 0.9 && /[a-zA-Z]{3}/.test(sdec) ? sdec : undefined;
}

/** Base32 written in space/dash-separated groups: strip separators and decode. */
function tryBase32Chunked(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/(?:[A-Z2-7]{2,8}[ \t-]){3,}[A-Z2-7]{2,8}={0,8}/g)) {
    const joined = m[0].replace(/[ \t-]+/g, '');
    if (joined.length < 16) continue;
    const decoded = tryBase32(joined);
    if (decoded) out.push(decoded);
  }
  return out;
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
    if (this.candidates > this.maxCandidates || Date.now() > this.deadline) this.exhausted = true;
    return !this.exhausted;
  }
  /** Cooperative checkpoint: stops the scan once the wall-clock deadline has passed. */
  tick(): boolean {
    if (!this.exhausted && Date.now() > this.deadline) this.exhausted = true;
    return !this.exhausted;
  }
}

/**
 * Applies each rule in turn, checking the deadline between rules, so a scan that
 * is already running stops at the next rule boundary once time is up (the
 * longest uninterrupted step is one linear regex over one capped view).
 */
function applyRules(rules: Rule[], text: string, hits: Set<string>, budget: Budget): void {
  for (const rule of rules) {
    if (!budget.tick()) return;
    if (rule.re.test(text)) hits.add(rule.code);
  }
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
  const views = [text, canon, folded, flattened, foldLeet(flattened), rot13(flattened), reverseString(flattened), rot47(canon), atbash(canon)];
  for (const view of views) {
    if (!budget.spend(view.length)) return;
    applyRules(INJECTION_RULES, view, acc.injection, budget);
    if (budget.exhausted) return;
  }
  for (const view of [text, canon, folded, flattened]) {
    applyRules(MARKDOWN_RULES, view, acc.injection, budget);
    if (budget.exhausted) return;
  }
  // Encoded-value exfil in external-URL positions: a *reversal* (mask), not a hard block. A value
  // that decodes to printable board text under any parameter name / path segment is neutralised; a
  // random id / sha / uuid decodes to binary and is ignored (Auditor r5-M1 / TW r5-H3b).
  if (!acc.reversal.has('markdown_encoded_value')) {
    for (const view of [text, folded]) {
      if (scanMarkdownEncoded(view, false, budget).hit) { acc.reversal.add('markdown_encoded_value'); break; }
      if (budget.exhausted) return;
    }
  }
  for (const view of [flattened, foldLeet(flattened), reverseString(flattened)]) {
    const collapsed = collapseLetters(view);
    if (!budget.spend(collapsed.length)) return;
    applyRules(COLLAPSED_RULES, collapsed, acc.injection, budget);
    if (budget.exhausted) return;
  }
  applyRules(REVERSAL_RULES, folded, acc.reversal, budget);
  applyRules(HOSTILE_UX_RULES, folded, acc.hostile, budget);
  if (budget.exhausted) return;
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
  for (const m of canon.matchAll(B32_CANDIDATE_RE)) {
    if (!budget.candidate()) return;
    const decoded = tryBase32(m[0]);
    if (decoded) decodedLayers.push(decoded);
  }
  // base64 chunked with spaces/dashes between groups: strip separators and
  // decode. Only runs that look like base64 rather than plain prose are
  // considered (mixed case plus a base64-only char), so ordinary
  // space-separated words never spend a candidate (keeps big benign views
  // from exhausting the budget).
  for (const m of source.matchAll(B64_CHUNKED_RE)) {
    const run = m[0];
    const chunks = run.split(/[ \t.,'"|-]+/).filter(Boolean);
    // A chunk that mixes case inside one token (or carries a base64-only char)
    // is a base64 group, not an English word. Require most chunks to look that
    // way so ordinary prose ("port 443 with TLS 1") is never decoded.
    const b64ish = chunks.filter((c) => (/[A-Z]/.test(c) && /[a-z]/.test(c)) || /[+/=]/.test(c)).length;
    if (b64ish < 2 || b64ish < chunks.length * 0.5) continue;
    const joined = run.replace(/[ \t.,'"|-]+/g, '');
    if (joined.length < 16) continue;
    if (!budget.candidate()) return;
    const decoded = tryBase64(joined);
    if (decoded) decodedLayers.push(decoded);
  }
  if (!budget.candidate()) return;
  for (const d of tryBase32Chunked(source)) decodedLayers.push(d);
  const qp = tryQuotedPrintable(canon);
  if (qp) decodedLayers.push(qp);
  for (const n of tryNumericSequence(canon)) decodedLayers.push(n);
  for (const n of tryOctalPrefixed(canon)) decodedLayers.push(n);
  for (const n of trySpacedHex(canon)) decodedLayers.push(n);
  const octal = tryOctalEscapes(canon);
  if (octal) decodedLayers.push(octal);
  if (!budget.tick()) return;
  const a85 = tryAscii85(text);
  if (a85) decodedLayers.push(a85);
  if (!budget.tick()) return;
  const morse = tryMorse(canon);
  if (morse) decodedLayers.push(morse);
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
  // Final checkpoint: the decoders run after the last in-loop tick, so an overrun there must still
  // flip the budget to exhausted and fail closed rather than return a clean verdict (Auditor r3-H1).
  budget.tick();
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
  // Unquoted values stop at whitespace, quotes, comma, semicolon, or a backtick (TW r8 LOW-4:
  // `export TOKEN=<your-token>` must not eat the closing markdown backtick). Backticks are also
  // accepted as a matching quote delimiter, same as ' and ".
  [/\b((?:password|passwd|pwd|api[_-]?key|apikey|secret|token|access[_-]?key|client[_-]?secret|aws_secret_access_key|aws_access_key_id|aws_session_token)\s*[:=]\s*)(["'`]?)[^\s"',;`]{4,}\2/gi, '$1[REDACTED]'],
  [/\b\d{3}-\d{2}-\d{4}\b/g, '[REDACTED_SSN]'],
  [/\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,8}\.(?!(?:[Pp][Nn][Gg]|[Jj][Pp][Ee]?[Gg]|[Gg][Ii][Ff]|[Ss][Vv][Gg]|[Ww][Ee][Bb][Pp]|[Aa][Vv][Ii][Ff]|[Ii][Cc][Oo]|[Bb][Mm][Pp]|[Tt][Ii][Ff][Ff]?)\b)[A-Za-z]{2,24}\b/g, '[REDACTED_EMAIL]'],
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
  // Encoded-value exfil in external-URL positions (Auditor r5-M1 / TW r5-H3b): redact any query
  // value / path segment / fragment that decodes to printable text, whatever the parameter name.
  const enc = scanMarkdownEncoded(out, true);
  if (enc.text !== out) { out = enc.text; masked += 1; }
  return { text: out, masked };
}
