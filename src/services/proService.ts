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
  refreshSslInfo,
  daysUntil,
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

export const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
export const CT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024;

export async function fetchWithTimeout(
  url: string,
  timeoutMs = 8000,
  init?: RequestInit,
  externalSignal?: AbortSignal,
  /** Hard response-size cap: a hostile/broken endpoint must not make the
   *  phone download/parse an unbounded body. CT logs get 5MB, rest 2MB. */
  maxBytes: number = DEFAULT_MAX_RESPONSE_BYTES,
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
  const tooLarge = () => new Error(`Response too large (over ${maxBytes} bytes) — status unknown.`);
  try {
    const declared = Number(res.headers?.get?.('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes) {
      try { await res.body?.cancel?.(); } catch { /* ignore */ }
      cleanup();
      throw tooLarge();
    }
  } catch (e: any) {
    if (/too large/.test(String(e?.message || ''))) throw e;
    /* unreadable headers: body cap below still applies */
  }
  const readStreamText = async (): Promise<string | null> => {
    const reader = (res as any).body?.getReader?.();
    if (!reader) return null;
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value?.byteLength || 0;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* ignore */ }
        throw tooLarge();
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.byteLength; }
    return new TextDecoder().decode(merged);
  };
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
          const run = (async () => {
            if (method === 'json' || method === 'text') {
              const streamed = await readStreamText();
              if (streamed !== null) {
                return method === 'text' ? streamed : JSON.parse(streamed);
              }
            }
            const value = await original.apply(res, args);
            if (method === 'text' && typeof value === 'string' &&
                new TextEncoder().encode(value).byteLength > maxBytes) throw tooLarge();
            if (method === 'json' && value !== undefined &&
                JSON.stringify(value).length > maxBytes) throw tooLarge();
            if (method === 'arrayBuffer' && value?.byteLength > maxBytes) throw tooLarge();
            if (method === 'blob' && value?.size > maxBytes) throw tooLarge();
            return value;
          })();
          return await Promise.race([run, abortPromise]);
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
  /** true = served from the 45s DoH cache (ms is then 0, not measured). */
  cached?: boolean;
}

/* DoH result cache (45s) + resolver health. Dashboard, DNS Lab email,
 * bulk and compare ask the same name/type repeatedly — one network run
 * serves them all. Cache lives in sessionStorage (survives in-tab
 * navigation, gone with the tab); in-flight dedupe is in-memory.
 * Propagation and speed races deliberately bypass this: they query each
 * resolver directly (dohFrom) because comparing/timing resolvers is
 * the whole point. */
export const DOH_CACHE_TTL_MS = 45 * 1000;
export const RESOLVER_HEALTH_SKIP_MS = 60 * 1000;
const DOH_CACHE_PREFIX = 'checkhost_doh_v1:';
const resolverFailedUntil = new Map<string, number>();
const dohCacheKeys = new Set<string>();

export function clearDohCache(): void {
  resolverFailedUntil.clear();
  try {
    if (typeof sessionStorage !== 'undefined') {
      dohCacheKeys.forEach((k) => sessionStorage.removeItem(DOH_CACHE_PREFIX + k));
    }
    dohCacheKeys.clear();
    if (typeof sessionStorage !== 'undefined') {
      const keys: string[] = [];
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k?.startsWith(DOH_CACHE_PREFIX)) keys.push(k);
      }
      keys.forEach((k) => sessionStorage.removeItem(k));
    }
  } catch { /* storage unavailable */ }
}

function readDohCache(key: string): DohJsonResult | null {
  try {
    if (typeof sessionStorage === 'undefined') return null;
    const raw = sessionStorage.getItem(DOH_CACHE_PREFIX + key);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.at !== 'number' || !parsed.result?.ok) return null;
    if (Date.now() - parsed.at >= DOH_CACHE_TTL_MS) {
      sessionStorage.removeItem(DOH_CACHE_PREFIX + key);
      return null;
    }
    return { ...parsed.result, ms: 0, cached: true };
  } catch {
    return null;
  }
}

function writeDohCache(key: string, result: DohJsonResult): void {
  if (!result.ok) return; // failures are never cached
  try {
    if (typeof sessionStorage === 'undefined') return;
    const raw = JSON.stringify({ at: Date.now(), result });
    if (raw.length > 64 * 1024) return; // huge TXT/DNSKEY sets: skip
    sessionStorage.setItem(DOH_CACHE_PREFIX + key, raw);
    dohCacheKeys.add(key);
  } catch { /* quota/private mode: dedupe still applies */ }
}

/** One DoH JSON query with resolver fallback. Only Status 0 (NOERROR)
 *  and 3 (NXDOMAIN) are answers; FORMERR/SERVFAIL/NOTIMP/REFUSED/other
 *  and TC (truncated) move to the next resolver, else unknown.
 *  Identical concurrent queries share one run; answers cache 45s.
 *  A resolver that just failed is skipped for ~60s (unless all are).
 *  Throws only on caller abort. */
export function dohJsonQuery(
  name: string,
  type: string,
  opts: { signal?: AbortSignal; timeoutMs?: number } = {},
): Promise<DohJsonResult> {
  if (opts.signal?.aborted) {
    return Promise.reject(new DOMException('Aborted', 'AbortError'));
  }
  const key = `${name.trim().toLowerCase().replace(/\.$/, '')}/${type.toUpperCase()}`;
  const cached = readDohCache(key);
  if (cached) return withCallerAbort(Promise.resolve(cached), opts.signal);
  return withCallerAbort(
    dedupeInFlight(`doh:${key}`, async () => {
      const result = await dohJsonQueryInner(name, type, opts.timeoutMs ?? 6000);
      writeDohCache(key, result);
      return result;
    }),
    opts.signal,
  );
}

async function dohJsonQueryInner(
  name: string, type: string, timeoutMs: number,
): Promise<DohJsonResult> {
  let lastError = 'All resolvers failed or timed out — status unknown.';
  let lastRcode: number | null = null;
  let order = DOH_FALLBACK_RESOLVERS;
  try {
    const pref = localStorage.getItem('checkhost_default_resolver');
    if (pref === 'google') order = [DOH_RESOLVERS[0], DOH_RESOLVERS[1], DOH_RESOLVERS[2]];
    else if (pref === 'cloudflare') order = DOH_FALLBACK_RESOLVERS;
  } catch { /* storage unavailable */ }
  const now = Date.now();
  const healthy = order.filter((r) => (resolverFailedUntil.get(r.name) || 0) <= now);
  if (healthy.length) order = healthy;
  for (const resolver of order) {
    const started = performance.now();
    try {
      const res = await fetchWithTimeout(resolver.url(name, type), timeoutMs, {
        headers: { accept: 'application/dns-json' },
      });
      if (!res.ok) {
        lastError = `${resolver.name} returned HTTP ${res.status}.`;
        // 429/5xx = resolver health; other 4xx may be query-specific.
        if (res.status === 429 || res.status >= 500) {
          resolverFailedUntil.set(resolver.name, Date.now() + RESOLVER_HEALTH_SKIP_MS);
        }
        continue;
      }
      const data = await res.json();
      if (!data || typeof data !== 'object' || typeof data.Status !== 'number') {
        lastError = `${resolver.name} returned an unreadable response.`;
        resolverFailedUntil.set(resolver.name, Date.now() + RESOLVER_HEALTH_SKIP_MS);
        continue;
      }
      const ms = Math.round(performance.now() - started);
      if (data.TC === true) {
        lastError = `${resolver.name} returned a truncated (TC) answer — incomplete.`;
        lastRcode = data.Status;
        continue; // resolver answered: not a health failure
      }
      if (data.Status !== 0 && data.Status !== 3) {
        // FORMERR/SERVFAIL/NOTIMP/REFUSED/other can be resolver-specific.
        lastError = `DNS status ${data.Status} from ${resolver.name}.`;
        lastRcode = data.Status;
        continue; // SERVFAIL etc. can be domain-specific, not resolver health
      }
      resolverFailedUntil.delete(resolver.name);
      return { ok: true, data, resolver: resolver.name, ms, rcode: data.Status };
    } catch {
      lastError = `${resolver.name} request failed or timed out.`;
      resolverFailedUntil.set(resolver.name, Date.now() + RESOLVER_HEALTH_SKIP_MS);
    }
  }
  return { ok: false, rcode: lastRcode, error: lastError };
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
export function withCallerAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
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
  // Source label names the server that actually answered (rdap.org
  // bootstrap vs the registry fallback), never a hardcoded rdap.org.
  let host = 'RDAP';
  try { host = new URL(url).hostname; } catch { /* keep generic */ }
  const source = host === 'rdap.org' ? 'RDAP via rdap.org' : `RDAP via registry (${host})`;
  return isIP ? parseRdapIp(data, query, source) : parseRdapDomain(data, query, new Date(), source);
}

/* RDAP result cache: positive 1h, definitive not-found 10m, in
 * sessionStorage. daysToExpiry is recomputed on read. Concurrent
 * identical lookups share one run via dedupeInFlight. */
export const RDAP_CACHE_TTL_MS = 60 * 60 * 1000;
export const RDAP_NEGATIVE_TTL_MS = 10 * 60 * 1000;
const RDAP_CACHE_PREFIX = 'checkhost_rdap_v1:';
const rdapCacheKeys = new Set<string>();

export function clearRdapCache(): void {
  try {
    if (typeof sessionStorage !== 'undefined') {
      rdapCacheKeys.forEach((k) => sessionStorage.removeItem(RDAP_CACHE_PREFIX + k));
      const keys: string[] = [];
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k?.startsWith(RDAP_CACHE_PREFIX)) keys.push(k);
      }
      keys.forEach((k) => sessionStorage.removeItem(k));
    }
  } catch { /* storage unavailable */ }
  rdapCacheKeys.clear();
}

function readRdapCache(key: string): { info?: RdapInfo; negative?: string } | null {
  try {
    if (typeof sessionStorage === 'undefined') return null;
    const raw = sessionStorage.getItem(RDAP_CACHE_PREFIX + key);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.at !== 'number') return null;
    const ttl = parsed.negative ? RDAP_NEGATIVE_TTL_MS : RDAP_CACHE_TTL_MS;
    if (Date.now() - parsed.at >= ttl) {
      sessionStorage.removeItem(RDAP_CACHE_PREFIX + key);
      return null;
    }
    if (parsed.negative) return { negative: String(parsed.negative) };
    if (!parsed.info || typeof parsed.info !== 'object') return null;
    const info = { ...parsed.info } as RdapInfo;
    if (info.expiresAt) info.daysToExpiry = daysUntil(info.expiresAt);
    return { info };
  } catch {
    return null;
  }
}

function writeRdapCache(key: string, entry: { info?: RdapInfo; negative?: string }): void {
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.setItem(RDAP_CACHE_PREFIX + key, JSON.stringify({ at: Date.now(), ...entry }));
    rdapCacheKeys.add(key);
  } catch { /* quota/private mode */ }
}

export function fetchRdap(query: string, isIP: boolean, signal?: AbortSignal): Promise<RdapInfo> {
  if (signal?.aborted) return Promise.reject(new DOMException('Aborted', 'AbortError'));
  const key = `${isIP ? 'ip' : 'domain'}:${query.trim().toLowerCase()}`;
  const cached = readRdapCache(key);
  if (cached?.info) return withCallerAbort(Promise.resolve(cached.info), signal);
  if (cached?.negative) {
    return withCallerAbort(Promise.reject(new RdapError('not-found', cached.negative)), signal);
  }
  return withCallerAbort(
    dedupeInFlight(`rdap:${key}`, async () => {
      try {
        const info = await fetchRdapInner(query, isIP);
        writeRdapCache(key, { info });
        return info;
      } catch (e: any) {
        if (e instanceof RdapError && e.code === 'not-found') {
          writeRdapCache(key, { negative: e.message });
        }
        throw e;
      }
    }),
    signal,
  );
}

async function fetchRdapInner(query: string, isIP: boolean): Promise<RdapInfo> {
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
      return await fetchRdapFrom(primaryUrl, query, isIP);
    } catch (e: any) {
      if (e instanceof RdapError && e.code !== 'unreachable') throw e;
      lastErr = e; // network failure / timeout / 429 / 5xx / wrong record: retry once
      if (attempt === 0) await abortableSleep(700);
    }
  }
  // Fallback: IANA bootstrap → registry RDAP directly.
  try {
    const kind = !isIP ? 'dns' : query.includes(':') ? 'ipv6' : 'ipv4';
    const services = await fetchRdapBootstrap(kind);
    const base = rdapBootstrapBase(services, query, isIP);
    if (base) return await fetchRdapFrom(`${base}${path}/${encodedQuery}`, query, isIP);
  } catch (e: any) {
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
const CT_CACHE_PREFIX = 'checkhost_ct_v2:'; // v2: v1 could hold poisoned empty subdomains

interface CtCacheEntry {
  at: number;
  ssl?: SslInfo | null;
  subdomains?: string[] | null;
  subdomainsTruncated?: boolean;
  sslNegativeAt?: number;
  subdomainsNegativeAt?: number;
  sslAt?: number;
  subdomainsAt?: number;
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
      // An empty cached list is poison, never a verdict — ignore it.
      subdomains: Array.isArray(parsed.subdomains) && parsed.subdomains.length
        ? parsed.subdomains.filter((n: any) => typeof n === 'string') : undefined,
      subdomainsTruncated: parsed.subdomainsTruncated === true,
      sslNegativeAt: typeof parsed.sslNegativeAt === 'number' ? parsed.sslNegativeAt : undefined,
      subdomainsNegativeAt: typeof parsed.subdomainsNegativeAt === 'number'
        ? parsed.subdomainsNegativeAt : undefined,
      sslAt: typeof parsed.sslAt === 'number' ? parsed.sslAt : undefined,
      subdomainsAt: typeof parsed.subdomainsAt === 'number' ? parsed.subdomainsAt : undefined,
    };
    ctMemoryCache.set(key, entry);
    return entry;
  } catch {
    return null; // corrupt/blocked storage = cache miss, never a crash
  }
}

export const SUBDOMAINS_CAP = 2000;
export type SubdomainList = string[] & { truncated?: boolean };
function capSubdomains(list: string[]): SubdomainList {
  const capped = list.slice(0, SUBDOMAINS_CAP) as SubdomainList;
  if (list.length > SUBDOMAINS_CAP) capped.truncated = true;
  return capped;
}

function writeCtCache(domain: string, patch: Partial<CtCacheEntry>): void {
  const key = domain.toLowerCase();
  const cleanPatch = { ...patch };
  // Cache poisoning guard: an empty subdomain list from ONE source must
  // never be cached (or overwrite a good list). Empty is only ever the
  // both-sources negative (subdomainsNegativeAt).
  if (Array.isArray(cleanPatch.subdomains)) {
    if (!cleanPatch.subdomains.length) {
      delete cleanPatch.subdomains;
      delete cleanPatch.subdomainsTruncated;
    } else if (cleanPatch.subdomains.length > SUBDOMAINS_CAP) {
      cleanPatch.subdomains = cleanPatch.subdomains.slice(0, SUBDOMAINS_CAP);
      cleanPatch.subdomainsTruncated = true;
    }
  }
  const entry: CtCacheEntry = { ...(readCtCache(key) || { at: Date.now() }), ...cleanPatch };
  if (cleanPatch.ssl) entry.sslAt = Date.now();
  if (cleanPatch.subdomains) entry.subdomainsAt = Date.now();
  entry.at = Math.max(entry.sslAt || 0, entry.subdomainsAt || 0, entry.at || 0) || Date.now();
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
  subdomainsTruncated: boolean;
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
  const sslAt = entry.sslAt ?? entry.at;
  const subdomainsAt = entry.subdomainsAt ?? entry.at;
  const ssl = now - sslAt < CT_CACHE_TTL_MS && entry.ssl
    ? { ...refreshSslInfo(entry.ssl, new Date(now)), cached: true, cacheAgeMs: now - sslAt } : null;
  const subdomains = now - subdomainsAt < CT_CACHE_TTL_MS && Array.isArray(entry.subdomains) && entry.subdomains.length
    ? entry.subdomains : null;
  const sslNegative = Boolean(entry.sslNegativeAt &&
    now - entry.sslNegativeAt < CT_NEGATIVE_TTL_MS);
  const subdomainsNegative = Boolean(entry.subdomainsNegativeAt &&
    now - entry.subdomainsNegativeAt < CT_NEGATIVE_TTL_MS);
  if (!ssl && !subdomains && !sslNegative && !subdomainsNegative) return null;
  return { ssl, subdomains, subdomainsTruncated: Boolean(subdomains && entry.subdomainsTruncated), cachedAt: entry.at, ageMs: now - entry.at, sslNegative, subdomainsNegative };
}

export function getCachedSslInfo(domain: string): SslInfo | null {
  return getCachedCt(domain)?.ssl ?? null;
}

export function getCachedSubdomains(domain: string): SubdomainList | null {
  const cached = getCachedCt(domain);
  if (!cached?.subdomains) return null;
  const list = [...cached.subdomains] as SubdomainList;
  if (cached.subdomainsTruncated) list.truncated = true;
  return list;
}

export function clearCtCache(domain?: string): void {
  if (domain) {
    ctMemoryCache.delete(domain.toLowerCase());
    try { localStorage.removeItem(CT_CACHE_PREFIX + domain.toLowerCase()); } catch { /* ignore */ }
    return;
  }
  ctMemoryCache.clear();
  try {
    if (typeof localStorage !== 'undefined' && typeof localStorage.length === 'number') {
      const keys: string[] = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k?.startsWith(CT_CACHE_PREFIX)) keys.push(k);
      }
      keys.forEach((k) => localStorage.removeItem(k));
    }
  } catch { /* ignore */ }
}

/** crt.sh fetch with one retry after backoff on 5xx/network failure. */
async function fetchCrtShEntries(query: string): Promise<any[]> {
  let lastErr: any;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetchWithTimeout(
        `https://crt.sh/?q=${encodeURIComponent(query)}&output=json`,
        12000, undefined, undefined, CT_MAX_RESPONSE_BYTES,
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
  ssl: SslInfo | null; subdomains: SubdomainList;
} {
  const ssl = selectSslCert(issuances, domain);
  const names = issuances.flatMap((i: any) => (Array.isArray(i?.dns_names) ? i.dns_names : []));
  const subdomains = capSubdomains(extractSubdomains(names, domain));
  writeCtCache(domain, {
    ...(ssl ? { ssl: { ...ssl, fetchedAt: new Date().toISOString() } } : {}),
    ...(subdomains.length
      ? { subdomains: [...subdomains], subdomainsTruncated: subdomains.truncated }
      : {}),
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
            // CAA issue ";" is the RFC 8659 "no CA may issue" value.
            detail: issue && issue.value.trim() === ';'
              ? 'CAA issue ";" — no certificate authority is authorised to issue for this domain.'
              : issue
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
        if (data?.TC === true) {
          return { resolver: resolver.name, answers: null, error: 'Truncated (TC) answer' };
        }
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
      12000, undefined, undefined, CT_MAX_RESPONSE_BYTES,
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
): Promise<SubdomainList> {
  const cached = getCachedCt(domain);
  if (cached?.subdomains) {
    const list = [...cached.subdomains] as SubdomainList;
    if (cached.subdomainsTruncated) list.truncated = true;
    return withCallerAbort(Promise.resolve(list), signal);
  }
  if (cached?.subdomainsNegative) return withCallerAbort(Promise.resolve([]), signal);
  return withCallerAbort(
    dedupeInFlight(`subdomains:${domain.toLowerCase()}`, () => fetchSubdomainsInner(domain)),
    signal,
  );
}

async function fetchSubdomainsInner(domain: string): Promise<SubdomainList> {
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
    const subdomains = capSubdomains(extractSubdomains(names, domain));
    const ssl = selectCrtShCert(entries, domain);
    writeCtCache(domain, {
      ...(subdomains.length
        ? { subdomains: [...subdomains], subdomainsTruncated: subdomains.truncated }
        : {}),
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
