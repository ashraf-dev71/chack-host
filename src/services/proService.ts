import type { DnsSecurityData, RdapInfo, SslInfo, VisitorIps } from '../types';
import {
  extractSubdomains,
  isValidIpv6,
  normalizeTxtRecords,
  parseCaaRecord,
  parseDkimRecordInfo,
  parseDmarc,
  parseRdapDomain,
  parseRdapIp,
  propagationVerdict,
  rdapBootstrapBase,
  parseSoaRecord,
  parseSpf,
  parseSrvRecord,
  selectCrtShCert,
  selectSslCert,
  type PropagationResult,
} from './proLogic.ts';

export type { VisitorIps } from '../types';

export const DKIM_SELECTORS = [
  'default',
  'google',
  'selector1',
  'selector2',
  'k1',
  'mail',
  'dkim',
  's1',
  's2',
];

export async function fetchWithTimeout(
  url: string,
  timeoutMs = 8000,
  init?: RequestInit,
  externalSignal?: AbortSignal,
): Promise<Response> {
  const controller = new AbortController();
  let settled = false;
  const cleanup = () => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', onExternalAbort);
  };
  // The timer covers headers AND body: a stalled res.json()/res.text()
  // must time out instead of hanging the card forever. Timeout surfaces
  // as TimeoutError, distinct from a caller-initiated AbortError.
  const timer = setTimeout(() => {
    controller.abort(new DOMException(`Request timed out after ${timeoutMs}ms`, 'TimeoutError'));
  }, timeoutMs);
  const onExternalAbort = () => controller.abort(
    externalSignal?.reason ?? new DOMException('Aborted', 'AbortError'),
  );
  if (externalSignal) {
    if (externalSignal.aborted) onExternalAbort();
    else externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  let res: Response;
  try {
    res = await fetch(url, { ...init, signal: controller.signal });
  } catch (e) {
    cleanup();
    throw e;
  }
  // Race every body reader against the abort signal (the underlying fetch
  // signal also tears the stream down). Cleanup runs when the body is
  // consumed, errors, or the timeout fires — whichever comes first.
  const abortPromise = new Promise<never>((_resolve, reject) => {
    if (controller.signal.aborted) reject(controller.signal.reason);
    else controller.signal.addEventListener('abort', () => {
      cleanup();
      reject(controller.signal.reason);
    }, { once: true });
  });
  abortPromise.catch(() => {}); // never an unhandled rejection
  for (const method of ['json', 'text', 'arrayBuffer', 'blob', 'formData'] as const) {
    const original = (res as any)[method];
    if (typeof original !== 'function') continue;
    try {
      (res as any)[method] = async (...args: any[]) => {
        try {
          return await Promise.race([original.apply(res, args), abortPromise]);
        } finally {
          cleanup();
        }
      };
    } catch { /* non-writable mock/response — fetch signal still applies */ }
  }
  return res;
}

/** True only when the CALLER cancelled — a fetchWithTimeout timeout also
 *  surfaces as an abort and must go through retry/fallback, not be
 *  swallowed as "user cancelled" (that left WHOIS skeletons forever). */
export const isCallerAbort = (signal?: AbortSignal): boolean => Boolean(signal?.aborted);

/** Improvement: identical concurrent requests (dashboard + compare +
 *  bulk asking for the same SSL/subdomain data) share one network run. */
const inFlight = new Map<string, Promise<any>>();
export function dedupeInFlight<T>(key: string, run: () => Promise<T>): Promise<T> {
  const existing = inFlight.get(key);
  if (existing) return existing as Promise<T>;
  const promise = run().finally(() => {
    if (inFlight.get(key) === promise) inFlight.delete(key);
  });
  // A caller that aborted stops waiting via withCallerAbort; the shared
  // run may still reject later with nobody listening. Mark it handled —
  // real callers still receive the rejection through the returned promise.
  promise.catch(() => {});
  inFlight.set(key, promise);
  return promise;
}

/* ---------- Shared DNS-over-HTTPS ----------
   One resolver set for dashboard + DNS Lab, so the two surfaces cannot
   contradict each other. Propagation queries all four; single lookups
   fall back Cloudflare -> Google -> AliDNS (dashboard DNS was
   Google-only: one Google outage blanked every record type).
   Verified CORS *: Google, Cloudflare, AliDNS, DNS.SB. Quad9 has no
   browser JSON API and is not claimed. do=true on Google/Cloudflare
   keeps DNSSEC RRSIG/AD visible for the Lab; answers are always
   filtered by record type by callers. */
export interface DohResolver {
  name: string;
  url: (name: string, type: string) => string;
}

export const DOH_RESOLVERS: DohResolver[] = [
  { name: 'Google', url: (n, t) => `https://dns.google/resolve?name=${encodeURIComponent(n)}&type=${t}&do=true` },
  { name: 'Cloudflare', url: (n, t) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(n)}&type=${t}&do=true` },
  { name: 'AliDNS', url: (n, t) => `https://dns.alidns.com/resolve?name=${encodeURIComponent(n)}&type=${t}` },
  { name: 'DNS.SB', url: (n, t) => `https://doh.dns.sb/dns-query?name=${encodeURIComponent(n)}&type=${t}` },
];

/** Single-query fallback order: Cloudflare, then Google, then AliDNS. */
export const DOH_FALLBACK_RESOLVERS: DohResolver[] = [
  DOH_RESOLVERS[1], DOH_RESOLVERS[0], DOH_RESOLVERS[2],
];

export interface DohJsonResult {
  /** true = a resolver answered (including NXDOMAIN/NODATA). */
  ok: boolean;
  data?: any;
  resolver?: string;
  ms?: number;
  rcode?: number | null;
  error?: string;
}

/** One DoH JSON query with resolver fallback. Network/HTTP failure and
 *  SERVFAIL/REFUSED (resolver-specific) move to the next resolver;
 *  NXDOMAIN/NODATA are real answers and return immediately. Throws only
 *  on caller abort. */
export async function dohJsonQuery(
  name: string,
  type: string,
  opts: { signal?: AbortSignal; timeoutMs?: number } = {},
): Promise<DohJsonResult> {
  const timeoutMs = opts.timeoutMs ?? 6000;
  let lastError = 'All resolvers failed or timed out — status unknown.';
  let order = DOH_FALLBACK_RESOLVERS;
  try {
    const pref = localStorage.getItem('checkhost_default_resolver');
    if (pref === 'google') order = [DOH_RESOLVERS[0], DOH_RESOLVERS[1], DOH_RESOLVERS[2]];
    else if (pref === 'cloudflare') order = DOH_FALLBACK_RESOLVERS;
  } catch { /* storage unavailable */ }
  for (const resolver of order) {
    if (opts.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
    const started = performance.now();
    try {
      const res = await fetchWithTimeout(resolver.url(name, type), timeoutMs, {
        headers: { accept: 'application/dns-json' },
      }, opts.signal);
      if (!res.ok) {
        lastError = `${resolver.name} returned HTTP ${res.status}.`;
        continue;
      }
      const data = await res.json();
      if (!data || typeof data !== 'object' || typeof data.Status !== 'number') {
        lastError = `${resolver.name} returned an unreadable response.`;
        continue;
      }
      const ms = Math.round(performance.now() - started);
      if (data.Status === 2 || data.Status === 5) {
        // SERVFAIL/REFUSED can be resolver-specific — try the next one,
        // but remember this answer if every resolver says the same.
        lastError = `DNS status ${data.Status} from ${resolver.name}.`;
        if (resolver === order[order.length - 1]) {
          return { ok: false, data, resolver: resolver.name, ms, rcode: data.Status, error: lastError };
        }
        continue;
      }
      return { ok: true, data, resolver: resolver.name, ms, rcode: data.Status };
    } catch (e: any) {
      if (isCallerAbort(opts.signal)) throw e;
      lastError = `${resolver.name} request failed or timed out.`;
    }
  }
  return { ok: false, rcode: null, error: lastError };
}

/* ---------- WHOIS via RDAP, resilient ----------
   Primary: rdap.org bootstrap (redirects to registry, CORS *).
   Transient network/429/5xx failures retry once with backoff, then fall
   back to the registry RDAP base resolved from IANA bootstrap files
   (data.iana.org/rdap/{dns,ipv4,ipv6}.json — verified CORS * 2026-12-16,
   as is rdap.verisign.com). 404 is a real "no record", never retried. */
export type RdapErrorCode = 'not-found' | 'unreachable' | 'failed';
export class RdapError extends Error {
  code: RdapErrorCode;
  constructor(code: RdapErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

const rdapBootstrapCache = new Map<string, Promise<any[]>>();

function fetchRdapBootstrap(kind: 'dns' | 'ipv4' | 'ipv6'): Promise<any[]> {
  let cached = rdapBootstrapCache.get(kind);
  if (!cached) {
    // No caller signal here: the cached promise is shared, so one caller
    // cancelling must not fail every other caller waiting on it.
    cached = (async () => {
      const res = await fetchWithTimeout(`https://data.iana.org/rdap/${kind}.json`, 8000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      return Array.isArray(data?.services) ? data.services : [];
    })().catch((e) => {
      rdapBootstrapCache.delete(kind);
      throw e;
    });
    rdapBootstrapCache.set(kind, cached);
  }
  return cached;
}

/** Await a shared promise, but let this caller stop waiting on abort
 *  without cancelling the shared work for anyone else. */
function withCallerAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(new DOMException('Aborted', 'AbortError'));
  return Promise.race([
    promise,
    new Promise<never>((_resolve, reject) => {
      signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true });
    }),
  ]);
}

function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException('Aborted', 'AbortError'));
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      reject(new DOMException('Aborted', 'AbortError'));
    }, { once: true });
  });
}

async function fetchRdapFrom(url: string, query: string, isIP: boolean, signal?: AbortSignal): Promise<RdapInfo> {
  const res = await fetchWithTimeout(url, 10000, { headers: { accept: 'application/rdap+json' } }, signal);
  if (res.status === 404) {
    throw new RdapError('not-found', isIP
      ? 'No RDAP record found for this IP.'
      : 'No RDAP record found — this TLD may not publish RDAP, or the domain is not registered.');
  }
  if (!res.ok) throw new RdapError(res.status === 429 || res.status >= 500 ? 'unreachable' : 'failed', `RDAP lookup failed (HTTP ${res.status}).`);
  const data = await res.json();
  if (!data || typeof data !== 'object' || data.errorCode) {
    throw new RdapError('failed', 'RDAP registry returned no usable record for this query.');
  }
  return isIP ? parseRdapIp(data, query) : parseRdapDomain(data, query);
}

export async function fetchRdap(query: string, isIP: boolean, signal?: AbortSignal): Promise<RdapInfo> {
  if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
  const path = isIP ? 'ip' : 'domain';
  // IPv6 colons stay literal in the path — encodeURIComponent turns them
  // into %3A and rdap.org answers HTTP 400, so WHOIS could never load
  // for an IPv6 target and Retry could never succeed.
  const encodedQuery = isIP && query.includes(':')
    ? query.toLowerCase()
    : encodeURIComponent(query);
  const primaryUrl = `https://rdap.org/${path}/${encodedQuery}`;
  let lastErr: any;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await fetchRdapFrom(primaryUrl, query, isIP, signal);
    } catch (e: any) {
      if (isCallerAbort(signal)) throw e;
      if (e instanceof RdapError && e.code !== 'unreachable') throw e;
      lastErr = e; // network failure / timeout / 429 / 5xx: retry once
      if (attempt === 0) await abortableSleep(700, signal);
    }
  }
  // Fallback: IANA bootstrap → registry RDAP directly.
  try {
    const kind = !isIP ? 'dns' : query.includes(':') ? 'ipv6' : 'ipv4';
    const services = await withCallerAbort(fetchRdapBootstrap(kind), signal);
    const base = rdapBootstrapBase(services, query, isIP);
    if (base) return await fetchRdapFrom(`${base}${path}/${encodedQuery}`, query, isIP, signal);
  } catch (e: any) {
    if (isCallerAbort(signal)) throw e;
    if (e instanceof RdapError && e.code === 'not-found') throw e;
    lastErr = e;
  }
  throw new RdapError('unreachable',
    `WHOIS lookup failed — RDAP servers are unreachable right now${lastErr?.message ? ` (${lastErr.message})` : ''}. Please retry.`);
}

/**
 * SSL certificate from public certificate-transparency logs.
 * Browsers cannot read a site's live certificate, so this shows the newest
 * publicly logged certificate for the domain instead.
 *
 * CT cache (shared by SSL + subdomains, so Bulk/Compare/dashboard do not
 * each re-hit rate-limited CT APIs): localStorage + in-memory, 12h TTL
 * for positive results, 30m for a definitive "both sources answered
 * empty" negative. Failures are never negative-cached — a retry must
 * be able to succeed. CertSpotter is primary; crt.sh is fallback with
 * one retry after backoff (its 502s often arrive as CORS-less network
 * errors in the browser).
 */
export const CT_CACHE_TTL_MS = 12 * 60 * 60 * 1000;
export const CT_NEGATIVE_TTL_MS = 30 * 60 * 1000;
const CT_CACHE_PREFIX = 'checkhost_ct_v1:';

interface CtCacheEntry {
  at: number;
  ssl?: SslInfo | null;
  subdomains?: string[] | null;
  sslNegativeAt?: number;
  subdomainsNegativeAt?: number;
}
const ctMemoryCache = new Map<string, CtCacheEntry>();

function readCtCache(domain: string): CtCacheEntry | null {
  const key = domain.toLowerCase();
  const mem = ctMemoryCache.get(key);
  if (mem) return mem;
  try {
    const raw = typeof localStorage !== 'undefined'
      ? localStorage.getItem(CT_CACHE_PREFIX + key) : null;
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.at !== 'number') return null;
    const entry: CtCacheEntry = {
      at: parsed.at,
      ssl: parsed.ssl && typeof parsed.ssl === 'object' ? parsed.ssl : undefined,
      subdomains: Array.isArray(parsed.subdomains)
        ? parsed.subdomains.filter((n: any) => typeof n === 'string') : undefined,
      sslNegativeAt: typeof parsed.sslNegativeAt === 'number' ? parsed.sslNegativeAt : undefined,
      subdomainsNegativeAt: typeof parsed.subdomainsNegativeAt === 'number'
        ? parsed.subdomainsNegativeAt : undefined,
    };
    ctMemoryCache.set(key, entry);
    return entry;
  } catch {
    return null; // corrupt/blocked storage = cache miss, never a crash
  }
}

function writeCtCache(domain: string, patch: Partial<CtCacheEntry>): void {
  const key = domain.toLowerCase();
  const entry: CtCacheEntry = { ...(readCtCache(key) || { at: Date.now() }), ...patch };
  if (patch.ssl || patch.subdomains) entry.at = Date.now();
  ctMemoryCache.set(key, entry);
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(CT_CACHE_PREFIX + key, JSON.stringify(entry));
    }
  } catch { /* quota/private mode: in-memory cache still works */ }
}

export interface CachedCt {
  ssl: SslInfo | null;
  subdomains: string[] | null;
  cachedAt: number;
  ageMs: number;
  sslNegative: boolean;
  subdomainsNegative: boolean;
}

/** Fresh cached CT data for a domain, or null. UI can render SSL days /
 *  subdomains instantly from this and label them cached. */
export function getCachedCt(domain: string): CachedCt | null {
  const entry = readCtCache(domain);
  if (!entry) return null;
  const now = Date.now();
  const fresh = now - entry.at < CT_CACHE_TTL_MS;
  const ssl = fresh && entry.ssl
    ? { ...entry.ssl, cached: true, cacheAgeMs: now - entry.at } : null;
  const subdomains = fresh && Array.isArray(entry.subdomains) ? entry.subdomains : null;
  const sslNegative = Boolean(entry.sslNegativeAt &&
    now - entry.sslNegativeAt < CT_NEGATIVE_TTL_MS);
  const subdomainsNegative = Boolean(entry.subdomainsNegativeAt &&
    now - entry.subdomainsNegativeAt < CT_NEGATIVE_TTL_MS);
  if (!ssl && !subdomains && !sslNegative && !subdomainsNegative) return null;
  return { ssl, subdomains, cachedAt: entry.at, ageMs: now - entry.at, sslNegative, subdomainsNegative };
}

export function getCachedSslInfo(domain: string): SslInfo | null {
  return getCachedCt(domain)?.ssl ?? null;
}

export function getCachedSubdomains(domain: string): string[] | null {
  return getCachedCt(domain)?.subdomains ?? null;
}

export function clearCtCache(domain?: string): void {
  if (domain) {
    ctMemoryCache.delete(domain.toLowerCase());
    try { localStorage.removeItem(CT_CACHE_PREFIX + domain.toLowerCase()); } catch { /* ignore */ }
    return;
  }
  ctMemoryCache.clear();
}

/** crt.sh fetch with one retry after backoff on 5xx/network failure. */
async function fetchCrtShEntries(query: string): Promise<any[]> {
  let lastErr: any;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetchWithTimeout(
        `https://crt.sh/?q=${encodeURIComponent(query)}&output=json`,
        12000,
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      return Array.isArray(data) ? data : [];
    } catch (e: any) {
      lastErr = e;
      const retryable = !/^HTTP 4/.test(String(e?.message || ''));
      if (attempt === 0 && retryable) {
        await abortableSleep(700);
        continue;
      }
      throw e;
    }
  }
  throw lastErr;
}

function cacheFromSpotterIssuances(domain: string, issuances: any[]): {
  ssl: SslInfo | null; subdomains: string[];
} {
  const ssl = selectSslCert(issuances, domain);
  const names = issuances.flatMap((i: any) => (Array.isArray(i?.dns_names) ? i.dns_names : []));
  const subdomains = extractSubdomains(names, domain);
  writeCtCache(domain, {
    ...(ssl ? { ssl: { ...ssl, fetchedAt: new Date().toISOString() } } : {}),
    subdomains,
  });
  return { ssl, subdomains };
}

export function fetchSslInfo(domain: string, signal?: AbortSignal): Promise<SslInfo> {
  const cached = getCachedCt(domain);
  if (cached?.ssl) return withCallerAbort(Promise.resolve(cached.ssl), signal);
  if (cached?.sslNegative) {
    return withCallerAbort(
      Promise.reject(new Error('No certificate found in public CT logs for this domain.')), signal);
  }
  return withCallerAbort(
    dedupeInFlight(`ssl:${domain.toLowerCase()}`, () => fetchSslInfoInner(domain)),
    signal,
  );
}

async function fetchSslInfoInner(domain: string): Promise<SslInfo> {
  // CertSpotter primary.
  let spotterEmpty = false;
  let rateLimited = false;
  try {
    const issuances = await fetchCertSpotterIssuances(domain);
    const { ssl } = cacheFromSpotterIssuances(domain, issuances);
    if (ssl) return { ...ssl, cached: false, fetchedAt: new Date().toISOString() };
    spotterEmpty = true;
  } catch (e: any) {
    rateLimited = e?.message === 'rate-limited';
  }
  // crt.sh fallback, one retry on 502/network (see fetchCrtShEntries).
  try {
    const entries = await fetchCrtShEntries(domain);
    const ssl = selectCrtShCert(entries, domain);
    if (ssl) {
      writeCtCache(domain, { ssl: { ...ssl, fetchedAt: new Date().toISOString() } });
      return { ...ssl, cached: false, fetchedAt: new Date().toISOString() };
    }
    if (spotterEmpty) {
      // Both sources answered empty: definitive negative, cached 30m.
      writeCtCache(domain, { sslNegativeAt: Date.now() });
      throw new Error('No certificate found in public CT logs for this domain.');
    }
  } catch (e: any) {
    if (/^No certificate/.test(String(e?.message || ''))) throw e;
    // fall through to unknown below
  }
  if (rateLimited) {
    throw new Error('Certificate status unknown — CT lookup is rate-limited right now, try again in a minute.');
  }
  throw new Error('Certificate status unknown — certificate-transparency lookup failed. Please retry.');
}

async function fetchTxtRecords(
  name: string, signal?: AbortSignal,
): Promise<string[] | null> {
  // Shared DoH fallback Cloudflare -> Google -> AliDNS (was Google-only,
  // so one outage made DMARC/DKIM look unknown/missing everywhere).
  const result = await dohJsonQuery(name, 'TXT', { signal, timeoutMs: 5000 });
  if (!result.ok) return null; // unknown is not the same as missing
  const answers = Array.isArray(result.data?.Answer) ? result.data.Answer : [];
  return normalizeTxtRecords(
    answers.filter((a: any) => a?.type === 16).map((a: any) => String(a?.data || '')),
  );
}

/** SPF + DMARC + DKIM (common selectors) + CAA summary for a domain. */
export async function fetchDnsSecurity(
  domain: string,
  txtRecords: string[] | null,
  caaRaw: string[] | null,
  opts: { spfKnown?: boolean; caaKnown?: boolean; signal?: AbortSignal } = {},
): Promise<DnsSecurityData> {
  const spfKnown = opts.spfKnown ?? txtRecords !== null;
  const caaKnown = opts.caaKnown ?? caaRaw !== null;
  const [dmarcTxt, ...dkimResults] = await Promise.all([
    fetchTxtRecords(`_dmarc.${domain}`, opts.signal),
    ...DKIM_SELECTORS.map(async (selector) => {
      const records = await fetchTxtRecords(`${selector}._domainkey.${domain}`, opts.signal);
      return {
        selector,
        known: records !== null,
        info: records ? parseDkimRecordInfo(records) : null,
      };
    }),
  ]);

  const spf = spfKnown
    ? parseSpf(txtRecords || [])
    : { status: 'unknown' as const, detail: 'TXT lookup failed — SPF status unknown.', detailKey: 'spf-unknown' };
  const dmarc = dmarcTxt === null
    ? { status: 'unknown' as const, detail: 'DMARC lookup failed — status unknown.', detailKey: 'dmarc-unknown' }
    : parseDmarc(dmarcTxt);
  const found = dkimResults.filter((r) => r.info?.record);
  const testing = dkimResults.filter((r) => !r.info?.record && r.info?.testingRecord);
  // "Missing" needs every selector answered; partial failure = unknown.
  const dkimKnown = dkimResults.every((r) => r.known);
  const caa = (caaRaw || []).map(parseCaaRecord);
  const issue = caa.find((c) => c.tag === 'issue' || c.tag === 'issuewild');
  const iodefOnly = caa.length > 0 && !issue;

  // Missing DKIM is a warning, not a failure, when SPF + DMARC both
  // pass (custom selectors are invisible to us). Otherwise missing.
  const dkimSoftened = found.length === 0 && testing.length === 0 && dkimKnown &&
    spf.status === 'pass' && dmarc.status === 'pass';
  const emailHeadline = dkimSoftened
    ? 'SPF and DMARC pass; DKIM not found for common selectors (warning only).'
    : spf.status === 'pass' && dmarc.status === 'pass' && found.length > 0
      ? 'SPF, DKIM and DMARC all pass.'
      : 'Email authentication has gaps — see SPF / DMARC / DKIM below.';

  return {
    spfKnown,
    caaKnown,
    spf,
    dmarc,
    dkimSoftened,
    emailHeadline,
    dkim: {
      status: found.length > 0 ? 'pass' : dkimSoftened ? 'warn' : dkimKnown ? 'missing' : 'unknown',
      record: found[0]?.info?.record || undefined,
      detail:
        found.length > 0
          ? `DKIM key found for selector(s): ${found.map((f) => f.selector).join(', ')}.`
          : testing.length > 0
            ? `DKIM key found only in t=y testing mode for selector(s): ${testing.map((f) => f.selector).join(', ')} — receivers must not treat it as production signing.`
            : dkimSoftened
              ? `No DKIM key found for common selectors (${DKIM_SELECTORS.join(', ')}) — a warning, not a failure, because SPF and DMARC both pass. A custom selector may still exist.`
              : dkimKnown
                ? `No DKIM key found for common selectors (${DKIM_SELECTORS.join(', ')}). A custom selector may still exist.`
                : 'DKIM lookup failed — status unknown.',
      detailKey: found.length > 0 ? 'dkim-pass' : testing.length > 0 ? 'dkim-testing' : dkimSoftened ? 'dkim-missing-warning' : dkimKnown ? 'dkim-missing' : 'dkim-unknown',
      detailValue: found.length > 0 ? found.map((f) => f.selector).join(', ') : DKIM_SELECTORS.join(', '),
      selectorsChecked: DKIM_SELECTORS,
      foundSelectors: found.map((f) => f.selector),
    },
    caa: !caaKnown
      ? {
          status: 'unknown',
          detail: 'CAA lookup failed — status unknown.',
          detailKey: 'caa-unknown',
        }
      : caa.length > 0
        ? {
            // iodef-only (or other non-issue tags) restricts nothing.
            status: iodefOnly ? 'warn' : 'pass',
            record: (caaRaw || []).join(' | '),
            detail: issue
              ? `CAA restricts certificate issuance to: ${issue.value}.`
              : 'CAA records present but none restrict issuance (no issue/issuewild — iodef only reports) — any CA may still issue.',
            detailKey: issue ? 'caa-restricted' : 'caa-iodef-only',
            detailValue: issue?.value,
          }
        : {
            status: 'missing',
            detail: 'No CAA record — any certificate authority may issue for this domain.',
            detailKey: 'caa-missing',
          },
    dnssecNote: 'See the WHOIS / RDAP card for DNSSEC delegation status.',
  };
}

export { parseSoaRecord, parseSrvRecord, parseCaaRecord };

/* ---------- DNS propagation across public DoH resolvers ----------
   Same resolver set + same verdict logic as DNS Lab (DOH_RESOLVERS /
   propagationVerdict) — dashboard and Lab must never contradict. */
const TYPE_CODES: Record<string, number> = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, CAA: 257,
};

export async function fetchPropagation(
  domain: string, type: string, signal?: AbortSignal,
): Promise<PropagationResult[]> {
  const code = TYPE_CODES[type];
  if (!code) {
    return DOH_RESOLVERS.map((resolver) => ({ resolver: resolver.name, answers: null, error: 'Unsupported record type' }));
  }
  return Promise.all(
    DOH_RESOLVERS.map(async (resolver): Promise<PropagationResult> => {
      try {
        const res = await fetchWithTimeout(resolver.url(domain, type), 7000, {
          headers: { accept: 'application/dns-json' },
        }, signal);
        if (!res.ok) return { resolver: resolver.name, answers: null, error: `HTTP ${res.status}` };
        const data = await res.json();
        if (typeof data?.Status === 'number' && data.Status !== 0 && data.Status !== 3) {
          return { resolver: resolver.name, answers: null, error: `DNS status ${data.Status}` };
        }
        const rawAnswers = Array.isArray(data.Answer)
          ? data.Answer.filter((a: any) => a?.type === code && typeof a?.data === 'string').map((a: any) => a.data)
          : [];
        // TXT: join quoted chunks, drop base64 junk fragments — same
        // normalisation the Lab applies, so sets compare identically.
        const answers = type === 'TXT' ? normalizeTxtRecords(rawAnswers) : rawAnswers;
        return { resolver: resolver.name, answers };
      } catch (e: any) {
        if (isCallerAbort(signal)) throw e;
        return {
          resolver: resolver.name,
          answers: null,
          error: e?.name === 'AbortError' || e?.name === 'TimeoutError' ? 'Timed out' : 'Request failed',
        };
      }
    }),
  );
}

/** Propagation rows + shared verdict/headline in one call (dashboard). */
export async function fetchPropagationWithVerdict(
  domain: string, type: string, signal?: AbortSignal, lang: 'en' | 'bn' = 'en',
): Promise<{
  rows: PropagationResult[];
  summary: ReturnType<typeof propagationVerdict>['summary'];
  headline: string;
}> {
  const rows = await fetchPropagation(domain, type, signal);
  const { summary, headline } = propagationVerdict(rows, lang);
  return { rows, summary, headline };
}

/* ---------- Subdomains from CT logs (shares CT cache with SSL) ---------- */
const certSpotterCache = new Map<string, { at: number; promise: Promise<any[]> }>();
const CERT_SPOTTER_TTL_MS = 10 * 60 * 1000;

export function fetchCertSpotterIssuances(
  domain: string, signal?: AbortSignal,
): Promise<any[]> {
  const key = domain.toLowerCase();
  const cached = certSpotterCache.get(key);
  if (cached && Date.now() - cached.at < CERT_SPOTTER_TTL_MS) {
    return withCallerAbort(cached.promise, signal);
  }
  if (cached) certSpotterCache.delete(key);
  if (certSpotterCache.size >= 30) {
    const oldest = certSpotterCache.keys().next().value;
    if (oldest) certSpotterCache.delete(oldest);
  }
  const promise = (async () => {
    const res = await fetchWithTimeout(
      `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`,
      12000,
    );
    if (res.status === 429) throw new Error('rate-limited');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return Array.isArray(data) ? data : [];
  })().catch((e) => {
    if (certSpotterCache.get(key)?.promise === promise) certSpotterCache.delete(key);
    throw e;
  });
  certSpotterCache.set(key, { at: Date.now(), promise });
  // Shared promise: caller abort stops waiting, not the shared fetch.
  return withCallerAbort(promise, signal);
}

export function fetchSubdomains(
  domain: string, signal?: AbortSignal,
): Promise<string[]> {
  const cached = getCachedCt(domain);
  if (cached?.subdomains) return withCallerAbort(Promise.resolve(cached.subdomains), signal);
  if (cached?.subdomainsNegative) return withCallerAbort(Promise.resolve([]), signal);
  return withCallerAbort(
    dedupeInFlight(`subdomains:${domain.toLowerCase()}`, () => fetchSubdomainsInner(domain)),
    signal,
  );
}

async function fetchSubdomainsInner(domain: string): Promise<string[]> {
  // CertSpotter primary (also fills the shared SSL cache).
  let spotterEmpty = false;
  let rateLimited = false;
  try {
    const issuances = await fetchCertSpotterIssuances(domain);
    const { subdomains } = cacheFromSpotterIssuances(domain, issuances);
    if (subdomains.length > 0) return subdomains;
    spotterEmpty = true;
  } catch (e: any) {
    rateLimited = e?.message === 'rate-limited';
  }
  // crt.sh fallback with one retry on 502/network failure.
  try {
    const entries = await fetchCrtShEntries(`%.${domain}`);
    const names = entries.flatMap((e: any) => String(e?.name_value || '').split('\n'));
    const subdomains = extractSubdomains(names, domain);
    const ssl = selectCrtShCert(entries, domain);
    writeCtCache(domain, {
      subdomains,
      ...(ssl ? { ssl: { ...ssl, fetchedAt: new Date().toISOString() } } : {}),
    });
    if (subdomains.length > 0) return subdomains;
    if (spotterEmpty) {
      // Both sources answered empty: definitive negative, cached 30m.
      writeCtCache(domain, { subdomainsNegativeAt: Date.now() });
      return [];
    }
  } catch {
    // fall through to unknown below
  }
  // Empty + failure is unknown, never "No subdomains found".
  if (rateLimited) {
    throw new Error('Subdomain status unknown — CT lookup is rate-limited right now, try again in a minute.');
  }
  throw new Error('Subdomain status unknown — certificate-transparency lookup failed. Please retry.');
}

/* ---------- Visitor IPv4 / IPv6 (dual-stack / leak) ---------- */
export function fetchVisitorIps(signal?: AbortSignal): Promise<VisitorIps> {
  return withCallerAbort(dedupeInFlight('visitor-ips', fetchVisitorIpsInner), signal);
}

async function fetchVisitorIpsInner(): Promise<VisitorIps> {
  const get = async (
    url: string, family: 4 | 6,
  ): Promise<{ ip: string | null; known: boolean }> => {
    try {
      const res = await fetchWithTimeout(url, 6000);
      if (!res.ok) return { ip: null, known: false };
      const data = await res.json();
      if (typeof data?.ip !== 'string') return { ip: null, known: false };
      const ip = data.ip.trim();
      const valid = family === 4
        ? /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(ip)
        : isValidIpv6(ip);
      return valid ? { ip, known: true } : { ip: null, known: false };
    } catch {
      // Network failure / no such address family — indistinguishable from
      // the browser, so it is unknown, never "IPv4-only" / "no leak".
      return { ip: null, known: false };
    }
  };
  const [v4, v6] = await Promise.all([
    get('https://api4.ipify.org?format=json', 4),
    get('https://api6.ipify.org?format=json', 6),
  ]);
  // Both families reported explicitly so the UI can explain dual-stack:
  // present = measured, unknown = check failed (not "absent").
  const dualStack = v4.ip && v6.ip ? true
    : v4.known && v6.known ? false : null;
  const summary = v4.ip && v6.ip
    ? 'Dual-stack: both an IPv4 and an IPv6 address were measured. If a VPN/proxy only covers one family, the other can leak your real address.'
    : v4.ip && !v6.known
      ? 'IPv4 measured; the IPv6 check failed, so IPv6 presence is unknown — this is not proof of "IPv4-only" or "no leak".'
      : v6.ip && !v4.known
        ? 'IPv6 measured; the IPv4 check failed, so IPv4 presence is unknown — this is not proof of "IPv6-only".'
        : 'Neither family could be measured — dual-stack status is unknown.';
  return {
    ipv4: v4.ip, ipv6: v6.ip, ipv4Known: v4.known, ipv6Known: v6.known,
    ipv4State: v4.ip ? 'present' : 'unknown',
    ipv6State: v6.ip ? 'present' : 'unknown',
    dualStack, summary,
  };
}
