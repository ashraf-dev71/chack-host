/* DNS Resolver Check — pure logic (s5-final).
   Asks Cloudflare + Google DoH JSON the same question and classifies only
   what that timestamped sample proves. No React, no imports, erasable TS
   only (Node imports this file directly in tests).

   Honesty rules: unknown never counts as a verdict; clean exact-new needs
   the new value present AND no other values AND no partial dissent; a
   partial (TC / CNAME-only) sample blocks clean exact-new but is not
   "not answering" — only unknown samples (or zero answering) force the
   UNKNOWN verdict (precedence #1). */

export type ResolverId = 'cloudflare' | 'google';
export type RecordType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT';
export type SampleStatus = 'answer' | 'nodata' | 'nxdomain' | 'partial' | 'unknown';
export type VerdictKind =
  | 'unknown' | 'nxdomain' | 'nodata' | 'old-served' | 'exact-new'
  | 'new-plus-extras' | 'mixed' | 'none-match' | 'agree' | 'differ';

export const RESOLVER_IDS: ResolverId[] = ['cloudflare', 'google'];
export const RECORD_TYPES: RecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT'];

export interface ResolverSample {
  resolver: ResolverId;
  status: SampleStatus;
  /** Canonical values of the queried type, deduped + sorted. For a partial
   *  sample these are whatever terminal values were present (often none). */
  values: string[];
  /** Min TTL across the answer chain; negative answers use
   *  min(SOA TTL, SOA MINIMUM). null = resolver gave no usable TTL. */
  ttl: number | null;
  latencyMs: number;
  rcode: number | null;
  /** CNAME target the chain stopped at (partial samples). */
  partialTarget?: string;
  /** True when SERVFAIL was followed by a cd=1 answer (likely DNSSEC). */
  dnssecLikely?: boolean;
  error?: string;
}

export interface ClassifyInput {
  name: string;
  type: RecordType;
  /** Canonical (validateValue output). Non-TXT values are re-canonicalized
   *  defensively; TXT is taken exactly, case-sensitive. */
  newValue?: string;
  oldValue?: string;
  checkedAt: number;
}

export interface Verdict {
  kind: VerdictKind;
  /** Decisive extra values: non-matching values / partial targets for
   *  new-plus-extras, mixed, none-match, differ; old-matching actual
   *  values for old-served; [] otherwise. Sorted, deduped. */
  extras: string[];
  answering: number;
  total: number;
  partial: number;
  unknown: number;
  /** Epoch ms: max expiry across non-matching sampled entries (when the
   *  last sampled old/extra entry expires). null when no TTL is known or
   *  no recheck advice applies. */
  recheckAfter: number | null;
  checkedAt: number;
  /** Agreed value set (', '-joined) for kind 'agree'. */
  agreeValue?: string;
  dnssecLikelyResolvers: string[];
}

export type ValueValidation =
  | { ok: true; canonical: string }
  | { ok: false; errorKey: string };

/** Minimal structural fetch so tests can inject a mock. */
export type FetchImpl = (
  url: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    cache?: string;
    signal?: AbortSignal;
  },
) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>;

const TYPE_CODES: Record<RecordType, number> = { A: 1, AAAA: 28, CNAME: 5, MX: 15, TXT: 16 };
const CNAME_CODE = 5;
const SOA_CODE = 6;
const RCODE_NAMES: Record<number, string> = {
  0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN',
  4: 'NOTIMP', 5: 'REFUSED',
};

/* ------------------------------------------------------------------ */
/* Hostname normalization                                              */
/* ------------------------------------------------------------------ */

/**
 * Normalize a hostname / URL-ish input to a lowercase, punycoded,
 * trailing-dot-free hostname, or null when invalid. Scheme, path, query,
 * fragment, userinfo and port are stripped. Underscore labels are allowed
 * (_dmarc, selector._domainkey). An IPv4 literal normalizes to itself —
 * callers that must reject IPs check that separately.
 */
export function normalizeHostname(input: string): string | null {
  if (typeof input !== 'string') return null;
  let s = input.trim();
  if (!s || /[\s\u0000-\u001f\u007f]/.test(s)) return null;

  const scheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.exec(s);
  if (scheme) s = s.slice(scheme[0].length);
  else if (s.startsWith('//')) s = s.slice(2);

  const cut = s.search(/[/?#]/);
  if (cut >= 0) s = s.slice(0, cut);
  if (!s) return null;

  const at = s.lastIndexOf('@');
  if (at >= 0) s = s.slice(at + 1);
  if (!s || s.startsWith('[')) return null; // bracketed IP literal: not a hostname

  const colon = s.indexOf(':');
  if (colon >= 0) {
    const port = s.slice(colon + 1);
    if (!/^\d{1,5}$/.test(port) || Number(port) > 65535) return null;
    s = s.slice(0, colon);
  }
  if (s.endsWith('.')) s = s.slice(0, -1);
  if (!s) return null;

  let host: string;
  try {
    host = new URL('http://' + s).hostname; // IDN -> punycode, lowercases
  } catch {
    return null;
  }
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host || host.length > 253) return null;

  for (const label of host.split('.')) {
    if (label.length < 1 || label.length > 63) return null;
    if (!/^[a-z0-9_-]+$/.test(label)) return null;
    if (label.startsWith('-') || label.endsWith('-')) return null;
  }
  return host;
}

/* ------------------------------------------------------------------ */
/* IP canonicalization                                                 */
/* ------------------------------------------------------------------ */

/** Parse dotted IPv4 (leading zeros read as decimal, stripped). */
function parseIpv4(raw: string): number[] | null {
  const parts = raw.split('.');
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

/** Parse IPv6 to 16 bytes. Handles '::' and embedded IPv4. No zone ids. */
function parseIpv6(raw: string): number[] | null {
  let s = raw.trim().toLowerCase();
  if (!s || s.includes('%')) return null;

  if (s.includes('.')) {
    const lastColon = s.lastIndexOf(':');
    if (lastColon < 0) return null;
    const v4 = parseIpv4(s.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = s.slice(0, lastColon + 1) + hi + ':' + lo;
  }

  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (part: string): number[] | null => {
    if (part === '') return [];
    const groups: number[] = [];
    for (const g of part.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      groups.push(parseInt(g, 16));
    }
    return groups;
  };

  let groups: number[];
  if (halves.length === 2) {
    const left = parseGroups(halves[0]);
    const right = parseGroups(halves[1]);
    if (!left || !right) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null; // '::' must compress at least one group
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const all = parseGroups(s);
    if (!all || all.length !== 8) return null;
    groups = all;
  }

  const bytes: number[] = [];
  for (const g of groups) bytes.push(g >> 8, g & 0xff);
  return bytes;
}

/** RFC 5952-style compressed lowercase display from 16 bytes. */
function formatIpv6(bytes: number[]): string {
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((bytes[i] << 8) | bytes[i + 1]);

  let bestStart = -1;
  let bestLen = 0;
  let runStart = -1;
  let runLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (runStart < 0) { runStart = i; runLen = 1; } else runLen++;
      if (runLen > bestLen) { bestStart = runStart; bestLen = runLen; }
    } else {
      runStart = -1; runLen = 0;
    }
  }
  if (bestLen < 2) bestStart = -1;

  let out = '';
  for (let i = 0; i < 8; i++) {
    if (i === bestStart) {
      out += '::';
      i += bestLen - 1;
      continue;
    }
    if (out && !out.endsWith(':')) out += ':';
    out += groups[i].toString(16);
  }
  return out === '' ? '::' : out;
}

function isIpLiteral(raw: string): boolean {
  const s = raw.trim().replace(/^\[(.*)\]$/, '$1');
  return parseIpv4(s) !== null || parseIpv6(s) !== null;
}

function looksLikeHostname(raw: string): boolean {
  return /[a-z_-]/i.test(raw) && normalizeHostname(raw) !== null;
}

/* ------------------------------------------------------------------ */
/* TXT canonicalization                                                */
/* ------------------------------------------------------------------ */

/** Decode DNS presentation escapes: \" \\ \DDD and \c -> c. */
function decodeEscapes(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\' && i + 1 < s.length) {
      const digits = s.slice(i + 1, i + 4);
      if (/^\d{3}$/.test(digits)) {
        out += String.fromCharCode(Number(digits));
        i += 3;
      } else {
        out += s[i + 1];
        i += 1;
      }
    } else {
      out += s[i];
    }
  }
  return out;
}

/**
 * Canonical TXT value from DoH data or user paste: quoted character-string
 * chunks are unquoted, escapes decoded and chunks concatenated; unquoted
 * input keeps internal whitespace untouched. Case is always preserved.
 */
function parseTxtData(data: string): string {
  const s = data.trim();
  if (!s.includes('"')) return decodeEscapes(s);
  let out = '';
  let inQuote = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && i + 1 < s.length) {
      const digits = s.slice(i + 1, i + 4);
      if (/^\d{3}$/.test(digits)) {
        out += String.fromCharCode(Number(digits));
        i += 3;
      } else {
        out += s[i + 1];
        i += 1;
      }
    } else if (c === '"') {
      inQuote = !inQuote;
    } else if (inQuote) {
      out += c;
    } else if (!/\s/.test(c)) {
      out += c; // lenient: stray unquoted text between chunks
    }
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Value validation (user-entered new / old values)                    */
/* ------------------------------------------------------------------ */

/**
 * Validate + canonicalize an expected value for a record type.
 * errorKey is a stable i18n key suffix: 'empty', 'invalid-ip',
 * 'wrong-family', 'hostname-not-ip', 'ip-not-hostname',
 * 'invalid-hostname', 'invalid-mx', 'invalid-priority'.
 * MX without priority canonicalizes to the bare exchanger hostname and
 * matches any priority; '10 mail.example.com' pins the priority.
 * TXT must be one full record, exact and case-sensitive; surrounding
 * quotes are optional. (new === old is a UI inline error, checked there.)
 */
export function validateValue(type: RecordType, raw: string): ValueValidation {
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!s) return { ok: false, errorKey: 'empty' };

  if (type === 'A') {
    const v4 = parseIpv4(s);
    if (v4) return { ok: true, canonical: v4.join('.') };
    if (parseIpv6(s)) return { ok: false, errorKey: 'wrong-family' };
    if (looksLikeHostname(s)) return { ok: false, errorKey: 'hostname-not-ip' };
    return { ok: false, errorKey: 'invalid-ip' };
  }

  if (type === 'AAAA') {
    const v6 = parseIpv6(s);
    if (v6) return { ok: true, canonical: formatIpv6(v6) };
    if (parseIpv4(s)) return { ok: false, errorKey: 'wrong-family' };
    if (looksLikeHostname(s)) return { ok: false, errorKey: 'hostname-not-ip' };
    return { ok: false, errorKey: 'invalid-ip' };
  }

  if (type === 'CNAME') {
    if (isIpLiteral(s)) return { ok: false, errorKey: 'ip-not-hostname' };
    const host = normalizeHostname(s);
    if (!host) return { ok: false, errorKey: 'invalid-hostname' };
    return { ok: true, canonical: host };
  }

  if (type === 'MX') {
    const withPriority = /^(\d{1,6})\s+(\S+)$/.exec(s);
    if (withPriority) {
      const priority = Number(withPriority[1]);
      if (priority > 65535) return { ok: false, errorKey: 'invalid-priority' };
      if (withPriority[2] === '.') return { ok: true, canonical: priority + ' .' }; // null MX
      if (isIpLiteral(withPriority[2])) return { ok: false, errorKey: 'ip-not-hostname' };
      const host = normalizeHostname(withPriority[2]);
      if (!host) return { ok: false, errorKey: 'invalid-hostname' };
      return { ok: true, canonical: priority + ' ' + host };
    }
    if (/\s/.test(s)) return { ok: false, errorKey: 'invalid-mx' };
    if (isIpLiteral(s)) return { ok: false, errorKey: 'ip-not-hostname' };
    const host = normalizeHostname(s);
    if (!host) return { ok: false, errorKey: 'invalid-hostname' };
    return { ok: true, canonical: host };
  }

  // TXT
  const canonical = parseTxtData(s);
  if (!canonical) return { ok: false, errorKey: 'empty' };
  return { ok: true, canonical };
}

/** Canonicalize one DoH Answer data string; null = unparseable. */
function canonicalData(type: RecordType, data: string): string | null {
  const s = data.trim();
  if (type === 'A') {
    const v4 = parseIpv4(s);
    return v4 ? v4.join('.') : null;
  }
  if (type === 'AAAA') {
    const v6 = parseIpv6(s);
    return v6 ? formatIpv6(v6) : null;
  }
  if (type === 'CNAME') return normalizeHostname(s);
  if (type === 'MX') {
    const v = validateValue('MX', s);
    // DoH MX always carries a priority; a bare hostname here is malformed.
    return v.ok && /^\d+ /.test(v.canonical) ? v.canonical : null;
  }
  return parseTxtData(s);
}

/** Does an actual canonical value satisfy an expected canonical value?
 *  Only MX differs from equality: no priority in expected = any priority. */
function valueMatches(type: RecordType, expected: string, actual: string): boolean {
  if (type === 'MX' && !/^\d+ /.test(expected)) {
    return actual.replace(/^\d+ /, '') === expected;
  }
  return actual === expected;
}

function sortValues(type: RecordType, values: string[]): string[] {
  const key = (v: string): string => {
    if (type === 'A') {
      return v.split('.').map((p) => p.padStart(3, '0')).join('.');
    }
    if (type === 'MX') {
      const m = /^(\d+) (.*)$/.exec(v);
      return m ? m[2] + ' ' + m[1].padStart(5, '0') : v;
    }
    return v;
  };
  return [...values].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}

function dedupeSorted(type: RecordType, values: string[]): string[] {
  return sortValues(type, [...new Set(values)]);
}

/* ------------------------------------------------------------------ */
/* DoH response parsing                                                */
/* ------------------------------------------------------------------ */

interface DohRecord {
  name: string;
  type: number;
  ttl: number | null;
  data: string;
}

function asRecords(raw: unknown): DohRecord[] | null {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) return null;
  const out: DohRecord[] = [];
  for (const r of raw) {
    if (!r || typeof r !== 'object') continue;
    const rec = r as Record<string, unknown>;
    if (typeof rec.type !== 'number' || typeof rec.data !== 'string') continue;
    const ttlRaw = rec.TTL;
    out.push({
      name: typeof rec.name === 'string' ? rec.name : '',
      type: rec.type,
      ttl: typeof ttlRaw === 'number' && Number.isFinite(ttlRaw) && ttlRaw >= 0
        ? Math.floor(ttlRaw)
        : null,
      data: rec.data,
    });
  }
  return out;
}

function minTtl(records: DohRecord[]): number | null {
  let min: number | null = null;
  for (const r of records) {
    if (r.ttl !== null && (min === null || r.ttl < min)) min = r.ttl;
  }
  return min;
}

/** Negative-answer TTL: min(SOA TTL, SOA MINIMUM), else null. */
function negativeTtl(authority: DohRecord[]): number | null {
  for (const r of authority) {
    if (r.type !== SOA_CODE) continue;
    const fields = r.data.trim().split(/\s+/);
    const minimum = Number(fields[fields.length - 1]);
    if (!Number.isFinite(minimum) || minimum < 0) return r.ttl;
    return r.ttl === null ? Math.floor(minimum) : Math.min(r.ttl, Math.floor(minimum));
  }
  return null;
}

/** Follow the CNAME chain in Answer; return the final target, if any. */
function chainTarget(records: DohRecord[], queriedName: string): string | undefined {
  const byOwner = new Map<string, string>();
  let first: string | undefined;
  for (const r of records) {
    if (r.type !== CNAME_CODE) continue;
    const target = normalizeHostname(r.data);
    if (!target) continue;
    if (first === undefined) first = target;
    const owner = normalizeHostname(r.name);
    if (owner && !byOwner.has(owner)) byOwner.set(owner, target);
  }
  if (first === undefined) return undefined;
  let current: string | null | undefined = normalizeHostname(queriedName);
  let target: string | undefined;
  const seen = new Set<string>();
  while (current && byOwner.has(current) && !seen.has(current)) {
    seen.add(current);
    target = byOwner.get(current);
    current = target;
  }
  return target ?? first;
}

/**
 * Parse one Cloudflare/Google DoH JSON response into a ResolverSample.
 * Only the Answer section counts as records; Authority SOA only sets the
 * negative TTL. TC=1 is partial; a CNAME chain with no terminal record
 * for an A/AAAA query is partial; NXDOMAIN carrying a CNAME chain is
 * partial (the name exists, its target does not).
 */
export function parseDohResponse(
  resolver: ResolverId,
  json: unknown,
  queriedName: string,
  type: RecordType,
  latencyMs: number,
): ResolverSample {
  const base = { resolver, values: [] as string[], ttl: null, latencyMs, rcode: null };
  if (!json || typeof json !== 'object') {
    return { ...base, status: 'unknown', error: 'malformed-response' };
  }
  const doc = json as Record<string, unknown>;
  if (typeof doc.Status !== 'number') {
    return { ...base, status: 'unknown', error: 'malformed-response' };
  }
  const rcode = doc.Status;
  const answer = asRecords(doc.Answer);
  const authority = asRecords(doc.Authority);
  if (answer === null || authority === null) {
    return { ...base, status: 'unknown', rcode, error: 'malformed-response' };
  }
  const tc = doc.TC === true;
  const code = TYPE_CODES[type];
  const chain = answer.filter((r) => r.type === CNAME_CODE);
  const typed = answer.filter((r) => r.type === code);
  const target = type === 'CNAME' ? undefined : chainTarget(answer, queriedName);

  const values: string[] = [];
  for (const r of typed) {
    const canonical = canonicalData(type, r.data);
    if (canonical === null || canonical === '') {
      return { ...base, status: 'unknown', rcode, error: 'malformed-answer' };
    }
    values.push(canonical);
  }
  const sorted = dedupeSorted(type, values);
  const chainTtl = minTtl([...chain, ...typed]);

  if (rcode === 3) {
    if (target !== undefined && (type === 'A' || type === 'AAAA')) {
      return {
        resolver, status: 'partial', values: sorted, ttl: chainTtl,
        latencyMs, rcode, partialTarget: target,
      };
    }
    return {
      resolver, status: 'nxdomain', values: [], ttl: negativeTtl(authority),
      latencyMs, rcode,
    };
  }
  if (rcode !== 0) {
    return {
      resolver, status: 'unknown', values: [], ttl: null, latencyMs, rcode,
      error: RCODE_NAMES[rcode] ?? 'RCODE ' + rcode,
    };
  }

  if (tc) {
    const sample: ResolverSample = {
      resolver, status: 'partial', values: sorted, ttl: chainTtl, latencyMs, rcode,
    };
    if (target !== undefined) sample.partialTarget = target;
    return sample;
  }
  if (sorted.length > 0) {
    return { resolver, status: 'answer', values: sorted, ttl: chainTtl, latencyMs, rcode };
  }
  if (target !== undefined && (type === 'A' || type === 'AAAA')) {
    return {
      resolver, status: 'partial', values: [], ttl: chainTtl,
      latencyMs, rcode, partialTarget: target,
    };
  }
  return {
    resolver, status: 'nodata', values: [], ttl: negativeTtl(authority),
    latencyMs, rcode,
  };
}

/* ------------------------------------------------------------------ */
/* Classifier — precedence table 1-11                                  */
/* ------------------------------------------------------------------ */

function canonicalExpected(type: RecordType, value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  if (type === 'TXT') {
    // Exact, case-sensitive; only strip one optional surrounding quote pair
    // (proposal: surrounding quotes optional) — never re-parse the content.
    const s = value.trim();
    return s.length >= 2 && s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : value;
  }
  const v = validateValue(type, value);
  return v.ok ? v.canonical : value;
}

export function classify(samples: ResolverSample[], input: ClassifyInput): Verdict {
  const { type, checkedAt } = input;
  const newValue = canonicalExpected(type, input.newValue);
  const oldValue = canonicalExpected(type, input.oldValue);

  const answeringSamples = samples.filter(
    (s) => s.status === 'answer' || s.status === 'nodata' || s.status === 'nxdomain',
  );
  const partialSamples = samples.filter((s) => s.status === 'partial');
  const unknownCount = samples.filter((s) => s.status === 'unknown').length;

  const verdict = (
    kind: VerdictKind,
    extras: string[],
    recheckAfter: number | null,
    agreeValue?: string,
  ): Verdict => {
    const v: Verdict = {
      kind,
      extras: dedupeSorted(type, extras),
      answering: answeringSamples.length,
      total: samples.length,
      partial: partialSamples.length,
      unknown: unknownCount,
      recheckAfter,
      checkedAt,
      dnssecLikelyResolvers: samples.filter((s) => s.dnssecLikely).map((s) => s.resolver),
    };
    if (agreeValue !== undefined) v.agreeValue = agreeValue;
    return v;
  };

  /** Max sampled expiry across the given samples (null TTLs ignored). */
  const maxExpiry = (list: ResolverSample[]): number | null => {
    let max: number | null = null;
    for (const s of list) {
      if (s.ttl === null) continue;
      const expiry = checkedAt + s.ttl * 1000;
      if (max === null || expiry > max) max = expiry;
    }
    return max;
  };

  // #11 is a note, not a kind: dnssecLikelyResolvers rides on every verdict.
  // #1 UNKNOWN — any unknown sample, or nobody answering. No verdict guessed.
  if (unknownCount > 0 || answeringSamples.length === 0) {
    return verdict('unknown', [], null);
  }

  // #2 / #3 — only with no partial dissent; a partial sample means the
  // name demonstrably exists somewhere, so fall through to value logic.
  if (partialSamples.length === 0) {
    if (answeringSamples.every((s) => s.status === 'nxdomain')) {
      return verdict('nxdomain', [], null);
    }
    if (answeringSamples.every((s) => s.status === 'nodata')) {
      return verdict('nodata', [], null);
    }
  }

  const partialTargets = partialSamples
    .map((s) => s.partialTarget)
    .filter((t): t is string => t !== undefined);

  // #4 Old value still served anywhere (answering or partial values).
  if (oldValue !== undefined) {
    const serving = [...answeringSamples, ...partialSamples].filter((s) =>
      s.values.some((v) => valueMatches(type, oldValue, v)),
    );
    if (serving.length > 0) {
      const actuals = serving.flatMap((s) =>
        s.values.filter((v) => valueMatches(type, oldValue, v)),
      );
      return verdict('old-served', actuals, maxExpiry(serving));
    }
  }

  if (newValue !== undefined) {
    const presentIn = answeringSamples.filter((s) =>
      s.values.some((v) => valueMatches(type, newValue, v)),
    );
    const nonMatching = (s: ResolverSample): string[] =>
      s.values.filter((v) => !valueMatches(type, newValue, v));
    const extras = [
      ...answeringSamples.flatMap(nonMatching),
      ...partialSamples.flatMap(nonMatching),
      ...partialTargets,
    ];
    const nonMatchingSamples = [...answeringSamples, ...partialSamples].filter(
      (s) =>
        nonMatching(s).length > 0 ||
        s.status === 'nodata' ||
        s.status === 'nxdomain' ||
        s.status === 'partial',
    );

    // #5 Clean exact-new: present everywhere answering, no extras, no partial.
    if (
      presentIn.length === answeringSamples.length &&
      extras.length === 0 &&
      partialSamples.length === 0
    ) {
      return verdict('exact-new', [], null);
    }
    // #6 New present everywhere answering, but extras / partial dissent too.
    if (presentIn.length === answeringSamples.length && presentIn.length > 0) {
      return verdict('new-plus-extras', extras, maxExpiry(nonMatchingSamples));
    }
    // #7 Mixed: new in some answering samples, absent in others.
    if (presentIn.length > 0) {
      return verdict('mixed', extras, maxExpiry(nonMatchingSamples));
    }
    // #8 New value present nowhere (answers exist).
    return verdict('none-match', extras, maxExpiry(nonMatchingSamples));
  }

  // No new value: #9 agree / #10 differ. Set equality is on full canonical
  // values (MX priority included); status must match too.
  const signature = (s: ResolverSample): string => s.status + '|' + s.values.join('\n');
  const first = answeringSamples[0];
  const allSame = answeringSamples.every((s) => signature(s) === signature(first));
  if (allSame && partialSamples.length === 0) {
    return verdict('agree', [], null, first.values.join(', '));
  }
  const union = [...new Set(answeringSamples.flatMap((s) => s.values))];
  const inAll = union.filter((v) => answeringSamples.every((s) => s.values.includes(v)));
  const differing = union.filter((v) => !inAll.includes(v));
  return verdict(
    'differ',
    [...differing, ...partialTargets],
    maxExpiry([...answeringSamples, ...partialSamples]),
  );
}

/* ------------------------------------------------------------------ */
/* Fetching — parallel, no-store, 3s abort, one retry, cd=1 follow-up  */
/* ------------------------------------------------------------------ */

const ENDPOINTS: Record<ResolverId, string> = {
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/resolve',
};
const TIMEOUT_MS = 3000;
const RETRY_DELAY_MS = 800;

interface Attempt {
  sample: ResolverSample;
  retryable: boolean;
  servfail: boolean;
}

async function attemptOnce(
  resolver: ResolverId,
  name: string,
  type: RecordType,
  fetchImpl: FetchImpl,
  cd: boolean,
): Promise<Attempt> {
  const url =
    ENDPOINTS[resolver] +
    '?name=' + encodeURIComponent(name) +
    '&type=' + type +
    (cd ? '&cd=1' : '');
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, TIMEOUT_MS);
  const started = Date.now();
  const fail = (error: string, retryable: boolean, rcode: number | null = null): Attempt => ({
    sample: {
      resolver, status: 'unknown', values: [], ttl: null,
      latencyMs: Date.now() - started, rcode, error,
    },
    retryable,
    servfail: rcode === 2,
  });

  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: { accept: 'application/dns-json' },
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!res.ok) return fail('http-' + res.status, res.status >= 500);
    let json: unknown;
    try {
      json = await res.json();
    } catch {
      return fail('malformed-json', false);
    }
    const sample = parseDohResponse(resolver, json, name, type, Date.now() - started);
    return { sample, retryable: sample.rcode === 2, servfail: sample.rcode === 2 };
  } catch {
    return fail(timedOut ? 'timeout' : 'network', true);
  } finally {
    clearTimeout(timer);
  }
}

async function fetchOne(
  resolver: ResolverId,
  name: string,
  type: RecordType,
  fetchImpl: FetchImpl,
): Promise<ResolverSample> {
  let attempt = await attemptOnce(resolver, name, type, fetchImpl, false);
  // SERVFAIL goes straight to the cd=1 follow-up below (a plain retry would
  // just re-validate and fail the same way); other retryables get one retry.
  if (attempt.retryable && !attempt.servfail) {
    await new Promise((resolve) => setTimeout(resolve, RETRY_DELAY_MS));
    attempt = await attemptOnce(resolver, name, type, fetchImpl, false);
  }
  if (attempt.servfail) {
    // #11: checking-disabled follow-up on both providers. If it answers,
    // the signed answer was likely rejected by DNSSEC validation.
    const cdAttempt = await attemptOnce(resolver, name, type, fetchImpl, true);
    if (cdAttempt.sample.status !== 'unknown') {
      return { ...cdAttempt.sample, dnssecLikely: true };
    }
  }
  return attempt.sample;
}

/**
 * Query Cloudflare + Google in parallel for one name/type.
 * Returns [cloudflare, google] samples. Never throws: every failure is an
 * 'unknown' sample with an error string.
 */
export async function fetchResolverCheck(
  name: string,
  type: RecordType,
  fetchImpl?: FetchImpl,
): Promise<ResolverSample[]> {
  const normalized = normalizeHostname(name);
  if (!normalized) {
    return RESOLVER_IDS.map((resolver) => ({
      resolver, status: 'unknown' as SampleStatus, values: [], ttl: null,
      latencyMs: 0, rcode: null, error: 'invalid-hostname',
    }));
  }
  const impl: FetchImpl =
    fetchImpl ?? ((url, init) => fetch(url, init as RequestInit));
  return Promise.all(RESOLVER_IDS.map((resolver) => fetchOne(resolver, normalized, type, impl)));
}
