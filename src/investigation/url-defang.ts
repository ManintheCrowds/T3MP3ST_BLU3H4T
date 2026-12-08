/**
 * URL policy (c) for the investigation board: normalise, then defang every external URL.
 *
 * Step 1 (this section): a normalised VIEW of the text that URL matching runs on. The view is never
 * stored. Each view character keeps the raw span it came from, so a later rewrite can edit the raw
 * text in place (insertions only for an ordinary URL) instead of storing the normalised form.
 *
 * Normalisation, in order (TW r7 §5, Auditor r8 notes):
 *   1. HTML character references, one pass: named (a fixed table), decimal `&#58;`, hex `&#x3a;`.
 *      A numeric reference may omit the `;` (HTML attributes accept that). `&amp;#58;` decodes once
 *      to `&#58;`, as a browser does, not to `:`.
 *   2. One percent-decode pass, only for printable ASCII other than space (`%2F%2F` -> `//`,
 *      `%3A` -> `:`, `%6A` -> `j`). `%20` stays, so a benign URL is not split in the view.
 *   3. Unicode folding: slash lookalikes (U+2215, U+2044, U+FF0F, U+29F8) to `/`, backslash
 *      lookalikes to `\`, colon and full-stop lookalikes to `:` and `.`, then NFKC per character
 *      when NFKC gives ASCII (fullwidth `ｈｔｔｐｓ` -> `https`).
 *   4. Backslash to slash (`\\host`, `/\host`, `https:\\host`).
 *   5. Tab, CR, LF, NUL, other C0 controls and invisible format characters are NOT removed from
 *      the view (removing them everywhere would glue prose such as `Severity:\n//x` into a URL).
 *      Instead the scheme matchers below accept them, and spaces, between the scheme letters, the
 *      colon and the slashes (`ht\ttps://`, `https ://`, `java\nscript:`).
 *
 * Scheme policy is an ALLOWLIST, not a denylist: in a URL context `http` and `https` are external
 * web URLs (always defanged, with their host), `mailto` and `tel` are left as written, and every
 * other scheme (`javascript`, `vbscript`, `data`, `file`, `blob`, `ftp`, anything new) is defanged.
 */

export interface UrlView {
  /** The normalised text matchers run on. */
  text: string;
  /** Raw offset where view character i starts. */
  start: number[];
  /** Raw offset where view character i ends (exclusive). */
  end: number[];
}

/** Named references decoded in the view. Every name that spells a URL-relevant character, plus the common ones. */
const NAMED: Record<string, string> = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0',
  colon: ':', sol: '/', bsol: '\\', period: '.', comma: ',', semi: ';', excl: '!', quest: '?', num: '#',
  lpar: '(', rpar: ')', lsqb: '[', rsqb: ']', lbrack: '[', rbrack: ']', lcub: '{', rcub: '}', lbrace: '{', rbrace: '}',
  equals: '=', plus: '+', percnt: '%', commat: '@', dollar: '$', ast: '*', midast: '*', lowbar: '_', hyphen: '-', dash: '-',
  Tab: '\t', NewLine: '\n', grave: '`', Hat: '^', verbar: '|', vert: '|', tilde: '~',
};
/** Names a browser also accepts without the trailing `;`. */
const LEGACY_NO_SEMI = new Set(['amp', 'lt', 'gt', 'quot', 'nbsp', 'AMP', 'LT', 'GT', 'QUOT']);

const FOLD: Record<string, string> = {
  '\u2215': '/', '\u2044': '/', '\uff0f': '/', '\u29f8': '/',
  '\uff3c': '\\', '\u29f5': '\\', '\u2216': '\\', '\ufe68': '\\',
  '\uff1a': ':', '\u2236': ':', '\ufe55': ':', '\ufe13': ':',
  '\uff0e': '.', '\u3002': '.', '\uff61': '.', '\u2024': '.', '\ufe52': '.',
};

interface Piece { s: string; a: number; b: number }

const identity = (raw: string): UrlView => {
  const start: number[] = [];
  const end: number[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    start.push(i);
    end.push(i + 1);
  }
  return { text: raw, start, end };
};

const ENTITY_RE = /&(?:#[xX]([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,31}))(;?)/g;

const decodeEntities = (v: UrlView): UrlView => {
  const t = v.text;
  const pieces: Piece[] = [];
  let last = 0;
  for (const m of t.matchAll(ENTITY_RE)) {
    const i = m.index ?? 0;
    let out: string | undefined;
    if (m[1] !== undefined || m[2] !== undefined) {
      const cp = m[1] !== undefined ? parseInt(m[1], 16) : parseInt(m[2], 10);
      if (cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) out = String.fromCodePoint(cp);
    } else if (m[3] !== undefined && (m[4] === ';' || LEGACY_NO_SEMI.has(m[3]))) {
      out = NAMED[m[3]] ?? NAMED[m[3].toLowerCase()];
    }
    if (out === undefined) continue;
    if (i > last) pieces.push({ s: t.slice(last, i), a: last, b: i });
    // One view char per decoded char, all mapped to the whole reference.
    pieces.push({ s: out, a: i, b: i + m[0].length });
    last = i + m[0].length;
  }
  if (last === 0) return v;
  pieces.push({ s: t.slice(last), a: last, b: t.length });
  return composeSplit(v, pieces);
};

/** Like compose, but keeps a 1:1 map for unchanged runs (each char maps to its own raw span). */
const composeSplit = (v: UrlView, pieces: Piece[]): UrlView => {
  const start: number[] = [];
  const end: number[] = [];
  let text = '';
  for (const p of pieces) {
    const unchanged = p.b - p.a === p.s.length && v.text.slice(p.a, p.b) === p.s;
    for (let k = 0; k < p.s.length; k += 1) {
      if (unchanged) {
        start.push(v.start[p.a + k]);
        end.push(v.end[p.a + k]);
      } else {
        start.push(v.start[p.a]);
        end.push(v.end[p.b - 1]);
      }
    }
    text += p.s;
  }
  return { text, start, end };
};

const PCT_RE = /%([0-9a-fA-F]{2})/g;

const percentDecodeOnce = (v: UrlView): UrlView => {
  const t = v.text;
  const pieces: Piece[] = [];
  let last = 0;
  for (const m of t.matchAll(PCT_RE)) {
    const code = parseInt(m[1], 16);
    if (code < 0x21 || code > 0x7e) continue;
    const i = m.index ?? 0;
    if (i > last) pieces.push({ s: t.slice(last, i), a: last, b: i });
    pieces.push({ s: String.fromCharCode(code), a: i, b: i + 3 });
    last = i + 3;
  }
  if (last === 0) return v;
  pieces.push({ s: t.slice(last), a: last, b: t.length });
  return composeSplit(v, pieces);
};

const foldUnicode = (v: UrlView): UrlView => {
  const t = v.text;
  const pieces: Piece[] = [];
  let changed = false;
  for (let i = 0; i < t.length; ) {
    const cp = t.codePointAt(i) as number;
    const ch = String.fromCodePoint(cp);
    const n = ch.length;
    let out = FOLD[ch];
    if (out === undefined && cp > 0x7f) {
      const k = ch.normalize('NFKC');
      if (k !== ch && /^[\x21-\x7e]+$/.test(k)) out = k;
    }
    if (out === '\\' || ch === '\\') out = '/';
    if (out !== undefined && out !== ch) changed = true;
    pieces.push({ s: out ?? ch, a: i, b: i + n });
    i += n;
  }
  return changed ? composeSplit(v, pieces) : v;
};

/** Builds the normalised view of `raw` that URL matching runs on (see the file header for the steps). */
export function normaliseForUrls(raw: string): UrlView {
  return foldUnicode(percentDecodeOnce(decodeEntities(identity(raw))));
}

/** Characters a scheme may carry between its letters, colon and slashes in the view (step 5). */
export const SCHEME_GAP = '[\\t\\n\\r\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f\\u00ad\\u200b-\\u200f\\u2060\\ufeff]';
/** Same, plus a space (allowed before the colon: `https ://`). */
export const SCHEME_GAP_SP = '[ \\t\\n\\r\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f\\u00ad\\u200b-\\u200f\\u2060\\ufeff]';

/** Removes the gap characters, so `ht\ttps` reads `https`. */
export const squeezeScheme = (s: string): string => s.replace(new RegExp(SCHEME_GAP_SP, 'g'), '').toLowerCase();

export type SchemeClass = 'web' | 'pass' | 'defang';

/** Schemes left as written. Everything not listed here or in WEB_SCHEMES is defanged. */
export const PASS_SCHEMES: ReadonlySet<string> = new Set(['mailto', 'tel']);
/** External web schemes: defanged together with their host. */
export const WEB_SCHEMES: ReadonlySet<string> = new Set(['http', 'https']);

/** Allowlist classification of a scheme name (gap characters and case ignored). */
export function classifyScheme(name: string): SchemeClass {
  const s = squeezeScheme(name);
  if (WEB_SCHEMES.has(s)) return 'web';
  if (PASS_SCHEMES.has(s)) return 'pass';
  return 'defang';
}
