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

// ---------------------------------------------------------------------------
// Step 2: defang every external URL (option (c)).
// ---------------------------------------------------------------------------
//
// Defang scheme (one scheme, applied everywhere; every change is an insertion or a same-length
// letter swap, so the stored text stays readable and an ordinary URL can be read back exactly):
//
//   web URL          `http`/`https` -> `hxxp`/`hxxps`, the scheme colon -> `[:]`, every `.` in the
//                    host (userinfo and port included) -> `[.]`:
//                    `https://c2.example.invalid/p` -> `hxxps[:]//c2[.]example[.]invalid/p`
//   other scheme     in a URL context, the colon -> `[:]`: `javascript[:]...`, `data[:]image/png...`
//   protocol-relative `//host` (and `\\host`, `/\host`) -> `[//]host`, host dots -> `[.]`
//   obfuscated input the token that was obfuscated is wrapped as written: `&#58;` -> `[&#58;]`,
//                    `%2E` -> `[%2E]` (an attribute decodes it to `[:]` / `[.]`, which is still dead)
//   carrier          the markup that would make it clickable or auto-loading is escaped with a
//                    backslash, CommonMark's own "show this literally": `](` -> `]\(`, a tag or
//                    autolink `<` -> `\<`, a reference definition `[x]:` -> `\[x]:`, CSS `url(` -> `url\(`
//
// URL contexts (the only places a scheme is touched): an `http(s):` URL anywhere; any `scheme://`;
// a protocol-relative `//host.tld` after whitespace or a delimiter; the destination of a markdown
// inline link or image, an autolink, a reference definition, a URL-bearing HTML attribute (href,
// src, srcset, poster, action, formaction, data, background, cite, longdesc, lowsrc, dynsrc, ping,
// icon, manifest, codebase, archive, xlink:href) or CSS url()/@import; and a bare `javascript:`,
// `vbscript:` or `livescript:` followed by code, or `data:<type>/<subtype>`. Ordinary `word:` prose
// (`Note:`, `TODO:`, `Severity: high`, `10:30`) is never a URL context and is left as written.
//
// Not covered (see docs/governance/board-scp-gate.md): bare hostnames with no scheme
// (`sink.example.invalid`), `mailto:`/`tel:` (passed through by the allowlist), and text that is
// already stored.

const G = SCHEME_GAP;
const GS = SCHEME_GAP_SP;
const gapped = (word: string): string => [...word].map((c) => c).join(`${G}*`);

const WEB_RE = new RegExp(`h${G}*t${G}*t${G}*p${G}*(?:s${G}*)?${GS}*:${GS}*`, 'gi');
const GENERIC_RE = /(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,31}):\/\//g;
const PROTO_REL_RE = /(?<=^|[\s(=<>,"'`[{|])\/\/(?=[A-Za-z0-9])/g;
const SCRIPT_BARE_RE = new RegExp(`(?<![A-Za-z0-9+.-])(?:${gapped('javascript')}|${gapped('vbscript')}|${gapped('livescript')})${GS}*:(?=${G}*\\S)`, 'gi');
const DATA_BARE_RE = new RegExp(`(?<![A-Za-z0-9+.-])${gapped('data')}${GS}*:${G}*[A-Za-z]+/[A-Za-z0-9.+-]+[;,]`, 'gi');
const SCHEME_AT = new RegExp(`([A-Za-z](?:[A-Za-z0-9+.-]|${G})*)${GS}*:`, 'y');
/** Characters that end a host in the view. */
const HOST_END = /[\s/?#"'<>()[\]{}|^`\\,;]/;
const GAP_CHAR = new RegExp(G);

const MD_INLINE_RE = new RegExp(`\\]${G}*\\(`, 'g');
const AUTOLINK_RE = /<(?=[A-Za-z][A-Za-z0-9+.-]*:)/g;
const REFDEF_RE = /(?:^|\n)[ ]{0,3}(\[)[^\]\n]{1,999}\]:[ \t]*\n?[ \t]*/g;
const TAG_RE = /<[A-Za-z][A-Za-z0-9-]*(?=[\s/>])[^<>]*>?/g;
const ATTR_RE = new RegExp(`(?:^|[\\s"'/])(?:href|src|srcset|poster|action|formaction|data|background|cite|longdesc|lowsrc|dynsrc|ping|icon|manifest|codebase|archive|xlink:href)${GS}*=${GS}*["']?`, 'gi');
const CSS_URL_RE = new RegExp(`(?:${gapped('url')}${G}*(\\()|@import)${GS}*["']?`, 'gi');

interface Edit { a: number; b: number; s: string }

export interface DefangResult {
  /** The text to store. */
  text: string;
  /** Number of URLs or scheme tokens defanged (0 when the text is unchanged). */
  count: number;
}

class Defanger {
  readonly edits: Edit[] = [];
  readonly hit: boolean[];
  count = 0;
  constructor(readonly raw: string, readonly v: UrlView) {
    this.hit = new Array<boolean>(v.text.length).fill(false);
  }

  private wrap(i: number, j = i + 1): void {
    const a = this.v.start[i];
    const b = this.v.end[j - 1];
    this.edits.push({ a, b, s: `[${this.raw.slice(a, b)}]` });
  }

  private swap(i: number, to: string): void {
    const a = this.v.start[i];
    const b = this.v.end[i];
    this.edits.push({ a, b, s: to });
  }

  insertBefore(i: number, s: string): void {
    const a = this.v.start[i];
    this.edits.push({ a, b: a, s });
  }

  /** Wraps every dot of the host starting at view index `from`; returns the index the host ends at. */
  private host(from: number): number {
    const t = this.v.text;
    let k = from;
    while (k < t.length && !HOST_END.test(t[k])) {
      if (t[k] === '.') this.wrap(k);
      k += 1;
    }
    return k;
  }

  private mark(from: number, to: number): void {
    for (let k = from; k < to; k += 1) this.hit[k] = true;
  }

  web(): void {
    const t = this.v.text;
    for (const m of t.matchAll(WEB_RE)) {
      const i = m.index ?? 0;
      if (this.hit[i]) continue;
      let j = i + m[0].length;
      let slashes = 0;
      while (j < t.length && (t[j] === '/' || GAP_CHAR.test(t[j]))) {
        if (t[j] === '/') slashes += 1;
        j += 1;
      }
      if (slashes === 0) {
        // `https:host.tld` (no slashes) still resolves in a browser; plain `http: and` is prose.
        let k = j;
        while (k < t.length && !HOST_END.test(t[k])) k += 1;
        if (k === j || !/^[A-Za-z0-9]/.test(t[j]) || !t.slice(j, k).includes('.')) continue;
      }
      this.defangWebAt(i, m[0]);
      const end = this.host(j);
      this.mark(i, end);
      this.count += 1;
    }
  }

  /** `tt` -> `xx` (case kept) and the colon wrapped, for a web scheme whose match text starts at view index i. */
  private defangWebAt(i: number, matched: string): void {
    let ts = 0;
    for (let k = 0; k < matched.length; k += 1) {
      const c = matched[k];
      if ((c === 't' || c === 'T') && ts < 2) {
        this.swap(i + k, c === 't' ? 'x' : 'X');
        ts += 1;
      } else if (c === ':') {
        this.wrap(i + k);
        break;
      }
    }
  }

  generic(): void {
    const t = this.v.text;
    for (const m of t.matchAll(GENERIC_RE)) {
      const i = m.index ?? 0;
      if (this.hit[i] || classifyScheme(m[1]) !== 'defang') continue;
      const colon = i + m[1].length;
      this.wrap(colon);
      const end = this.host(colon + 3);
      this.mark(i, end);
      this.count += 1;
    }
  }

  protoRelative(): void {
    const t = this.v.text;
    for (const m of t.matchAll(PROTO_REL_RE)) {
      const i = m.index ?? 0;
      if (this.hit[i]) continue;
      let k = i + 2;
      while (k < t.length && !HOST_END.test(t[k])) k += 1;
      if (!t.slice(i + 2, k).includes('.')) continue;
      this.wrap(i, i + 2);
      this.host(i + 2);
      this.mark(i, k);
      this.count += 1;
    }
  }

  bareScripts(): void {
    const t = this.v.text;
    for (const re of [SCRIPT_BARE_RE, DATA_BARE_RE]) {
      for (const m of t.matchAll(re)) {
        const i = m.index ?? 0;
        if (this.hit[i]) continue;
        const colon = i + m[0].indexOf(':');
        this.wrap(colon);
        this.mark(i, colon + 1);
        this.count += 1;
      }
    }
  }

  /** A URL-context destination starting at view index j: defang its scheme by the allowlist. Returns true when it is (or already was) defanged. */
  destination(j: number): boolean {
    const t = this.v.text;
    while (j < t.length && (t[j] === ' ' || t[j] === '\t' || t[j] === '<')) j += 1;
    if (this.hit[j]) return true;
    if (t.startsWith('//', j)) {
      this.wrap(j, j + 2);
      const end = this.host(j + 2);
      this.mark(j, end);
      this.count += 1;
      return true;
    }
    SCHEME_AT.lastIndex = j;
    const m = SCHEME_AT.exec(t);
    if (!m) return false;
    const cls = classifyScheme(m[1]);
    if (cls === 'pass') return false;
    if (cls === 'web') this.defangWebAt(j, m[0]);
    else this.wrap(j + m[0].length - 1);
    this.mark(j, j + m[0].length);
    this.count += 1;
    return true;
  }

  carriers(): void {
    const t = this.v.text;
    for (const m of t.matchAll(MD_INLINE_RE)) {
      const open = (m.index ?? 0) + m[0].length - 1;
      if (this.destination(open + 1)) this.insertBefore(open, '\\');
    }
    for (const m of t.matchAll(AUTOLINK_RE)) {
      const i = m.index ?? 0;
      if (this.destination(i + 1)) this.insertBefore(i, '\\');
    }
    for (const m of t.matchAll(REFDEF_RE)) {
      const bracket = (m.index ?? 0) + m[0].indexOf('[');
      if (this.destination((m.index ?? 0) + m[0].length)) this.insertBefore(bracket, '\\');
    }
    for (const tag of t.matchAll(TAG_RE)) {
      const base = tag.index ?? 0;
      let live = false;
      for (const a of tag[0].matchAll(ATTR_RE)) {
        const at = base + (a.index ?? 0) + a[0].length;
        if (this.destination(at)) live = true;
        // srcset and similar lists: every comma-separated entry is a destination.
        if (/^\s*srcset/i.test(a[0].replace(/^["'/\s]/, ''))) {
          let k = at;
          while (k < base + tag[0].length && t[k] !== '"' && t[k] !== "'" && t[k] !== '>') {
            if (t[k] === ',' && this.destination(k + 1)) live = true;
            k += 1;
          }
        }
      }
      // Any URL already defanged inside the tag (web or protocol-relative scan) also makes it a live carrier.
      if (!live) for (let k = base; k < base + tag[0].length; k += 1) if (this.hit[k]) live = true;
      if (live) this.insertBefore(base, '\\');
    }
    for (const m of t.matchAll(CSS_URL_RE)) {
      const i = m.index ?? 0;
      if (this.destination(i + m[0].length) && m[1] !== undefined) this.insertBefore(i + m[0].indexOf('('), '\\');
    }
  }

  apply(): string {
    const seen = new Set<string>();
    const edits = this.edits
      .filter((e) => {
        const key = `${e.a}:${e.b}:${e.a === e.b ? e.s : ''}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .sort((x, y) => x.a - y.a || x.b - x.a - (y.b - y.a));
    let out = '';
    let pos = 0;
    for (const e of edits) {
      if (e.a < pos) continue; // overlaps an earlier edit
      out += this.raw.slice(pos, e.a) + e.s;
      pos = e.b;
    }
    return out + this.raw.slice(pos);
  }
}

/**
 * Defangs every external URL in `raw` (see the scheme above). Returns the text unchanged, with
 * count 0, when there is no URL context in it. Idempotent: defanging defanged text changes nothing.
 */
export function defangExternalUrls(raw: string): DefangResult {
  const v = normaliseForUrls(raw);
  const d = new Defanger(raw, v);
  d.web();
  d.generic();
  d.protoRelative();
  d.bareScripts();
  d.carriers();
  if (d.edits.length === 0) return { text: raw, count: 0 };
  const text = d.apply();
  return text === raw ? { text: raw, count: 0 } : { text, count: d.count };
}
