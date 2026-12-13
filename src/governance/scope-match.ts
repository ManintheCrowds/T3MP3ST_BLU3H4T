/**
 * Shared authorized-scope matching for governance gates and mission phase checks.
 *
 * Every target is parsed into a strict grammar before it is matched. Anything
 * that does not fully parse is out of scope. Matching is on whole DNS labels
 * or exact IP/CIDR containment, never on substrings.
 */

import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';

export type CanonicalTarget =
  | { kind: 'host'; host: string; port?: number; path?: string; canonical: string }
  | { kind: 'ip'; host: string; version: 4 | 6; port?: number; path?: string; canonical: string }
  | { kind: 'cidr'; network: string; prefix: number; version: 4 | 6; canonical: string }
  | { kind: 'url'; host: string; hostKind: 'host' | 'ip'; version?: 4 | 6; canonical: string };

/** Characters that never appear in an authorized target, URL or not. */
// eslint-disable-next-line no-control-regex
const FORBIDDEN = /[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff;|&$`<>(){}'"\\!*^~#?,]/u;
// For URLs, brackets (IPv6), ?, #, & and ~ are part of the syntax; still refuse the rest.
// eslint-disable-next-line no-control-regex
const FORBIDDEN_URL = /[\s\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff;|$`<>(){}'"\\!*^,]/u;
const LDH_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const PATH = /^\/[A-Za-z0-9._%/+=:-]{0,512}$/;
const MAX_TARGET_LENGTH = 2048;
/** URL schemes a target may carry; any other scheme (file:, ftp:, gopher:, ...) is not a network target we scope. */
const URL_SCHEMES = new Set(['http', 'https']);

/**
 * A path is the charset check plus: no "." or ".." segment, and no percent
 * escape that is malformed or hides a dot, slash, backslash or NUL (a
 * downstream decoder would turn it into traversal or a truncated string).
 */
function validPath(path: string): boolean {
  if (!PATH.test(path)) return false;
  if (path.split('/').some((segment) => segment === '.' || segment === '..')) return false;
  for (const match of path.matchAll(/%(.{0,2})/g)) {
    const hex = match[1] ?? '';
    if (!/^[0-9A-Fa-f]{2}$/.test(hex)) return false;
    if (['2e', '2f', '5c', '00'].includes(hex.toLowerCase())) return false;
  }
  return true;
}

function canonicalHost(raw: string): string | undefined {
  if (raw.length === 0 || raw.length > 254) return undefined;
  let host = raw.endsWith('.') ? raw.slice(0, -1) : raw;
  if (host.endsWith('.')) return undefined;
  // IDNA: Unicode labels become punycode; anything IDNA refuses is invalid.
  host = domainToASCII(host.toLowerCase());
  if (!host || host.length > 253) return undefined;
  const labels = host.split('.');
  if (!labels.every((label) => LDH_LABEL.test(label))) return undefined;
  // All-numeric dotted names must be real IPv4 addresses, not legacy forms.
  if (labels.every((label) => /^[0-9]+$/.test(label)) || /^0x/i.test(labels[labels.length - 1] ?? '')) return undefined;
  return host;
}

function canonicalIp(raw: string): { host: string; version: 4 | 6 } | undefined {
  const bare = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw;
  const version = isIP(bare);
  if (version === 4) {
    if (bare.split('.').some((octet) => octet.length > 1 && octet.startsWith('0'))) return undefined;
    return { host: bare, version: 4 };
  }
  if (version === 6) {
    if (bare.includes('%')) return undefined;
    const host = new URL(`http://[${bare}]/`).hostname.slice(1, -1);
    return { host, version: 6 };
  }
  return undefined;
}

function parsePort(raw: string | undefined): number | undefined | null {
  if (raw === undefined) return undefined;
  if (!/^[0-9]{1,5}$/.test(raw)) return null;
  const port = Number(raw);
  return port >= 1 && port <= 65535 ? port : null;
}

function ipv4ToBigInt(ip: string): bigint {
  return ip.split('.').reduce((acc, octet) => (acc << 8n) | BigInt(Number(octet)), 0n);
}

function ipv6ToBigInt(ip: string): bigint {
  const [head, tail] = ip.includes('::') ? ip.split('::') : [ip, undefined];
  const left = head ? head.split(':') : [];
  const right = tail !== undefined && tail !== '' ? tail.split(':') : [];
  const expand = (groups: string[]) =>
    groups.flatMap((group) => {
      if (group.includes('.')) {
        const v4 = ipv4ToBigInt(group);
        return [Number(v4 >> 16n).toString(16), Number(v4 & 0xffffn).toString(16)];
      }
      return [group];
    });
  const l = expand(left);
  const r = expand(right);
  const fill = tail === undefined ? [] : new Array(8 - l.length - r.length).fill('0');
  return [...l, ...fill, ...r].reduce((acc, group) => (acc << 16n) | BigInt(parseInt(group || '0', 16)), 0n);
}

function ipToBigInt(ip: string, version: 4 | 6): bigint {
  return version === 4 ? ipv4ToBigInt(ip) : ipv6ToBigInt(ip);
}

function parseCidr(raw: string): CanonicalTarget | undefined {
  const match = /^([^/]+)\/([0-9]{1,3})$/.exec(raw);
  if (!match) return undefined;
  const ip = canonicalIp(match[1]);
  if (!ip) return undefined;
  const prefix = Number(match[2]);
  const bits = ip.version === 4 ? 32 : 128;
  if (prefix > bits || String(prefix) !== match[2]) return undefined;
  const value = ipToBigInt(ip.host, ip.version);
  const hostBits = BigInt(bits - prefix);
  // Host bits must be zero: "192.0.2.10/24" is ambiguous and refused.
  if (hostBits > 0n && (value & ((1n << hostBits) - 1n)) !== 0n) return undefined;
  return { kind: 'cidr', network: ip.host, prefix, version: ip.version, canonical: `${ip.host}/${prefix}` };
}

function parseUrl(raw: string): CanonicalTarget | undefined {
  if (FORBIDDEN_URL.test(raw)) return undefined;
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(raw);
  if (!scheme || !URL_SCHEMES.has((scheme[1] ?? '').toLowerCase())) return undefined;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }
  if (url.username || url.password) return undefined;
  // The authority as written must hold no userinfo either (e.g. "@" with an empty user).
  const authority = raw.slice(scheme[0].length).split(/[/?#]/, 1)[0] ?? '';
  if (authority.includes('@') || authority.includes('\\')) return undefined;
  const hostname = url.hostname;
  if (!hostname) return undefined;
  const writtenHost = authority.replace(/:[0-9]*$/, '');
  const ip = canonicalIp(hostname);
  if (ip) {
    // Refuse URLs whose written host was a legacy or non-canonical IP form the URL parser rewrote.
    if (!canonicalIp(writtenHost)) return undefined;
    return { kind: 'url', host: ip.host, hostKind: 'ip', version: ip.version, canonical: url.href };
  }
  const host = canonicalHost(hostname);
  if (!host || canonicalHost(writtenHost) !== host) return undefined;
  return { kind: 'url', host, hostKind: 'host', canonical: url.href };
}

/**
 * Parses a target into one of: a hostname (RFC 1123 LDH labels, IDNA-normalised,
 * lowercased, one optional trailing dot dropped) with optional port and path, an
 * IPv4/IPv6 address with optional port and path, a CIDR block, or a URL checked by
 * hostname. Returns undefined for anything else, including whitespace, control
 * characters, shell metacharacters and userinfo.
 */
export function canonicalizeTarget(target: unknown): CanonicalTarget | undefined {
  if (typeof target !== 'string' || target.length === 0 || target.length > MAX_TARGET_LENGTH) return undefined;
  if (target.includes('://')) return parseUrl(target);
  if (FORBIDDEN.test(target) || target.includes('@')) return undefined;

  const cidr = parseCidr(target);
  if (cidr) return cidr;
  // Anything shaped like ip/prefix that is not a clean CIDR block is refused, not read as a path.
  if (/^[^/]+\/[0-9]+$/.test(target) && canonicalIp(target.split('/')[0] ?? '')) return undefined;

  // Bracketed IPv6 with optional port and path: [2001:db8::1]:443/x
  const bracketed = /^(\[[0-9a-fA-F:.]+\])(?::([0-9]+))?(\/.*)?$/.exec(target);
  if (target.startsWith('[')) {
    if (!bracketed) return undefined;
    const ip = canonicalIp(bracketed[1]);
    const port = parsePort(bracketed[2]);
    const path = bracketed[3];
    if (!ip || ip.version !== 6 || port === null || (path !== undefined && !validPath(path))) return undefined;
    const canonical = `[${ip.host}]${port ? `:${port}` : ''}${path ?? ''}`;
    return { kind: 'ip', host: ip.host, version: 6, port: port ?? undefined, path, canonical };
  }

  // A bare IP (IPv6 without brackets cannot carry a port or path).
  const bareV6 = canonicalIp(target);
  if (bareV6) {
    return { kind: 'ip', host: bareV6.host, version: bareV6.version, canonical: bareV6.host };
  }

  const slash = target.indexOf('/');
  const authority = slash === -1 ? target : target.slice(0, slash);
  const path = slash === -1 ? undefined : target.slice(slash);
  if (path !== undefined && !validPath(path)) return undefined;
  const portMatch = /^(.*?)(?::([0-9]+))?$/.exec(authority);
  const hostPart = portMatch?.[1] ?? '';
  const port = parsePort(portMatch?.[2]);
  if (port === null || hostPart.includes(':')) return undefined;
  const suffix = `${port ? `:${port}` : ''}${path ?? ''}`;

  const ip = canonicalIp(hostPart);
  if (ip) return { kind: 'ip', host: ip.host, version: ip.version, port: port ?? undefined, path, canonical: `${ip.host}${suffix}` };
  const host = canonicalHost(hostPart);
  if (!host) return undefined;
  return { kind: 'host', host, port: port ?? undefined, path, canonical: `${host}${suffix}` };
}

type ScopePattern =
  | { kind: 'suffix'; base: string }
  | { kind: 'host'; host: string }
  | { kind: 'ip'; host: string; version: 4 | 6 }
  | { kind: 'cidr'; network: bigint; prefix: number; version: 4 | 6 }
  | { kind: 'url'; canonical: string };

function parsePattern(pattern: unknown): ScopePattern | undefined {
  if (typeof pattern !== 'string') return undefined;
  if (pattern.startsWith('.')) {
    const base = canonicalHost(pattern.slice(1));
    return base ? { kind: 'suffix', base } : undefined;
  }
  const parsed = canonicalizeTarget(pattern);
  if (!parsed) return undefined;
  switch (parsed.kind) {
    case 'host':
      return parsed.port || parsed.path ? { kind: 'url', canonical: parsed.canonical } : { kind: 'host', host: parsed.host };
    case 'ip':
      return parsed.port || parsed.path ? { kind: 'url', canonical: parsed.canonical } : { kind: 'ip', host: parsed.host, version: parsed.version };
    case 'cidr':
      return { kind: 'cidr', network: ipToBigInt(parsed.network, parsed.version), prefix: parsed.prefix, version: parsed.version };
    case 'url':
      return { kind: 'url', canonical: parsed.canonical };
  }
}

function inCidr(ip: string, version: 4 | 6, pattern: Extract<ScopePattern, { kind: 'cidr' }>, prefix = version === 4 ? 32 : 128): boolean {
  if (version !== pattern.version || prefix < pattern.prefix) return false;
  const bits = BigInt((version === 4 ? 32 : 128) - pattern.prefix);
  return ipToBigInt(ip, version) >> bits === pattern.network >> bits;
}

function hostMatches(target: CanonicalTarget, pattern: ScopePattern): boolean {
  const host = target.kind === 'cidr' ? undefined : target.host;
  const isIp = target.kind === 'ip' || (target.kind === 'url' && target.hostKind === 'ip');
  switch (pattern.kind) {
    case 'suffix':
      return !!host && !isIp && (host === pattern.base || host.endsWith(`.${pattern.base}`));
    case 'host':
      return !!host && !isIp && host === pattern.host;
    case 'ip':
      return !!host && isIp && host === pattern.host;
    case 'cidr': {
      if (target.kind === 'cidr') return inCidr(target.network, target.version, pattern, target.prefix);
      if (!host || !isIp) return false;
      const version = target.kind === 'ip' ? target.version : (target.version as 4 | 6);
      return inCidr(host, version, pattern);
    }
    case 'url':
      return target.canonical === pattern.canonical;
  }
}

/**
 * Returns true when `target` is authorized by at least one pattern in `scopePatterns`.
 *
 * Patterns:
 * - `.example.test`: that domain and any subdomain, on whole labels
 * - a hostname or IP: exactly that host (any port or path on it)
 * - a CIDR block: any address or narrower block inside it
 * - a URL or host with port/path: exactly that canonical target
 *
 * Targets that do not fully parse (see canonicalizeTarget) are never in scope.
 */
export function isTargetInAuthorizedScope(target: string, scopePatterns: readonly string[]): boolean {
  if (!Array.isArray(scopePatterns) || scopePatterns.length === 0) return false;
  const parsed = canonicalizeTarget(target);
  if (!parsed) return false;
  return scopePatterns.some((raw) => {
    const pattern = parsePattern(raw);
    return pattern ? hostMatches(parsed, pattern) : false;
  });
}
