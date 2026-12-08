/**
 * Independent "is there still a live external URL?" check for option (c) tests (Round 10).
 *
 * It does NOT reuse the defanger's normaliser, and it is deliberately more aggressive: it decodes HTML
 * references and percent escapes up to three times, applies NFKC to the whole string, folds slash
 * lookalikes and backslashes, and removes ALL whitespace, controls and invisible characters before
 * looking for a scheme or a protocol-relative host. Text this oracle calls dead has no URL a browser,
 * a markdown renderer or an HTML attribute parser would load or follow, as far as these decodings go.
 * It is an oracle for tests, not a second policy: a pass here is evidence, not proof.
 */
const NAMED: Record<string, string> = { colon: ':', sol: '/', bsol: '\\', period: '.', lpar: '(', rpar: ')', amp: '&', lt: '<', gt: '>', quot: '"', tab: '\t', newline: '\n', nbsp: ' ' };

export const aggressiveNormalise = (s: string): string => {
  let t = s;
  for (let r = 0; r < 3; r += 1) {
    t = t
      .replace(/&#x([0-9a-f]+);?/gi, (m, h: string) => {
        const c = parseInt(h, 16);
        return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : m;
      })
      .replace(/&#([0-9]+);?/g, (m, d: string) => {
        const c = parseInt(d, 10);
        return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : m;
      })
      .replace(/&(colon|sol|bsol|period|lpar|rpar|amp|lt|gt|quot|tab|newline|nbsp);?/gi, (_m, n: string) => NAMED[n.toLowerCase()]);
    t = t.replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
  }
  t = t.normalize('NFKC').replace(/[\u2215\u2044\u29f8\\]/g, '/').replace(/[\u2236\ufe55]/g, ':').replace(/[\u3002\uff61]/g, '.');
  return t.replace(/[\s\u0000-\u001f\u007f\u00ad\u200b-\u200f\u2060\ufeff]/gu, '').toLowerCase();
};

const LIVE = [
  /(?:https?|ftp|file|blob|wss?):\/*[\p{L}\p{N}]/u,
  /(?:javascript|vbscript|livescript):/u,
  /data:[a-z]+\//u,
  /\/\/[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+/u,
];

/** True when `s` still carries a scheme or protocol-relative URL a client would load or follow. */
export const hasLiveUrl = (s: string): boolean => {
  const t = aggressiveNormalise(s);
  return LIVE.some((re) => re.test(t));
};

/** Reverses the documented defang scheme (tests only): drops the wrappers and escapes, `hxxp` -> `http`. */
export const refang = (s: string): string =>
  s
    .replace(/\[(:|\.|\/\/|\\\\|\/\\|%[0-9A-Fa-f]{2}|&#?[0-9A-Za-z]+;?)\]/g, '$1')
    .replace(/\\([(<[])/g, '$1')
    .replace(/(h)([xX]{2})(ps?)(?=[\t\n ]*(?::|&|%))/gi, (_m, h: string, xx: string, p: string) => h + xx.replace(/x/g, 't').replace(/X/g, 'T') + p);
