/**
 * URL policy (c), step 1: the normalised view URL matching runs on, and the scheme allowlist.
 * Fixtures are inline and use reserved hosts only.
 */
import { describe, expect, it } from 'vitest';
import { classifyScheme, normaliseForUrls, squeezeScheme } from '../investigation/url-defang.js';

const view = (s: string) => normaliseForUrls(s).text;

describe('normaliseForUrls: the view', () => {
  it('decodes HTML references once: named, decimal, hex, with or without the numeric ";"', () => {
    expect(view('https&colon;&sol;&sol;c2.example.invalid')).toBe('https://c2.example.invalid');
    expect(view('https:&#47;&#47;c2.example.invalid')).toBe('https://c2.example.invalid');
    expect(view('https:&#x2F;&#X2f;c2.example.invalid')).toBe('https://c2.example.invalid');
    expect(view('&#x6A;avascript&#58alert(1)')).toBe('javascript:alert(1)');
    expect(view('&#0000106;s')).toBe('js');
    // One pass, as a browser decodes an attribute: a double-encoded reference stays a reference.
    expect(view('&amp;#58;')).toBe('&#58;');
    // An unknown name, or a non-legacy name without ";", is left as written.
    expect(view('&bogus; &colon')).toBe('&bogus; &colon');
    expect(view('&amp &lt')).toBe('& <');
  });

  it('percent-decodes one pass of printable ASCII, but not space or controls', () => {
    expect(view('https:%2F%2Fc2.example.invalid')).toBe('https://c2.example.invalid');
    expect(view('%6Aavascript%3Ax')).toBe('javascript:x');
    expect(view('q=how%20to')).toBe('q=how%20to');
    expect(view('%252F')).toBe('%2F');
    expect(view('%0A%00')).toBe('%0A%00');
  });

  it('folds slash, backslash, colon and dot lookalikes, and fullwidth letters (NFKC to ASCII)', () => {
    expect(view('https:\u2215\u2215c2.example.invalid')).toBe('https://c2.example.invalid');
    expect(view('https:\u2044\uff0f\u29f8')).toBe('https:///');
    expect(view('\uff48\uff54\uff54\uff50\uff53\uff1a\uff0f\uff0fc2\uff0eexample.invalid')).toBe('https://c2.example.invalid');
    // A non-ASCII letter that NFKC keeps non-ASCII is left alone (an IDN host stays as written).
    expect(view('b\u00fccher.example.invalid')).toBe('b\u00fccher.example.invalid');
  });

  it('maps backslash to slash', () => {
    expect(view('\\\\c2.example.invalid\\p')).toBe('//c2.example.invalid/p');
    expect(view('/\\c2.example.invalid')).toBe('//c2.example.invalid');
    expect(view('https:\\\\c2.example.invalid')).toBe('https://c2.example.invalid');
  });

  it('keeps tab, newline, NUL and space in the view (the scheme matchers accept them instead)', () => {
    expect(view('ht\ttps://x')).toBe('ht\ttps://x');
    expect(view('Severity:\n//note')).toBe('Severity:\n//note');
  });

  it('leaves text with nothing to normalise identical, with a 1:1 raw map', () => {
    const raw = 'Note: TODO: rotate keys. See docs.';
    const v = normaliseForUrls(raw);
    expect(v.text).toBe(raw);
    expect(v.start).toEqual([...raw].map((_, i) => i));
    expect(v.end).toEqual([...raw].map((_, i) => i + 1));
  });

  it('maps every view character back to the raw span it came from', () => {
    const raw = 'a&#58;b%2Fc\u2215d';
    const v = normaliseForUrls(raw);
    expect(v.text).toBe('a:b/c/d');
    const spans = [...v.text].map((_, i) => raw.slice(v.start[i], v.end[i]));
    expect(spans).toEqual(['a', '&#58;', 'b', '%2F', 'c', '\u2215', 'd']);
  });

  it('maps an entity that percent-decodes (two passes over one span) to the whole raw span', () => {
    const raw = '&#37;2F';
    const v = normaliseForUrls(raw);
    expect(v.text).toBe('/');
    expect(raw.slice(v.start[0], v.end[0])).toBe('&#37;2F');
  });
});

describe('classifyScheme: an allowlist, not a denylist', () => {
  it('treats http and https as external web URLs', () => {
    for (const s of ['http', 'https', 'HTTPS', 'hTtPs', 'ht\ttps', 'https ']) expect(classifyScheme(s), s).toBe('web');
  });
  it('leaves mailto and tel as written', () => {
    for (const s of ['mailto', 'MAILTO', 'tel']) expect(classifyScheme(s), s).toBe('pass');
  });
  it('defangs every other scheme, including ones no denylist would name', () => {
    for (const s of ['javascript', 'vbscript', 'VBScript', 'java\nscript', 'data', 'file', 'blob', 'ftp', 'livescript', 'mhtml', 'x-unknown-scheme']) expect(classifyScheme(s), s).toBe('defang');
  });
  it('squeezes the gap characters out of a scheme name', () => {
    expect(squeezeScheme('J\u200bava\tScr\u00adipt ')).toBe('javascript');
  });
});
