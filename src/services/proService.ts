import type { DnsSecurityData, RdapInfo, SslInfo } from '../types';
import {
  isValidIpv6,
  parseCaaRecord,
  parseDkimRecord,
  parseDmarc,
  parseRdapDomain,
  parseRdapIp,
  rdapBootstrapBase,
  parseSoaRecord,
  parseSpf,
  parseSrvRecord,
  selectCrtShCert,
  selectSslCert,
} from './proLogic.ts';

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
  // Keep the timer armed after headers arrive so a stalled response body
  // (res.json()/res.text()) also times out instead of hanging the card.
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) controller.abort();
    else externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', onExternalAbort);
  }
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

function fetchRdapBootstrap(kind: 'dns' | 'ipv4' | 'ipv6', signal?: AbortSignal): Promise<any[]> {
  let cached = rdapBootstrapCache.get(kind);
  if (!cached) {
    cached = (async () => {
      const res = await fetchWithTimeout(`https://data.iana.org/rdap/${kind}.json`, 8000, undefined, signal);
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
  const primaryUrl = `https://rdap.org/${path}/${encodeURIComponent(query)}`;
  let lastErr: any;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await fetchRdapFrom(primaryUrl, query, isIP, signal);
    } catch (e: any) {
      if (signal?.aborted || e?.name === 'AbortError') throw e;
      if (e instanceof RdapError && e.code !== 'unreachable') throw e;
      lastErr = e; // network failure / timeout / 429 / 5xx: retry once
      if (attempt === 0) await abortableSleep(700, signal);
    }
  }
  // Fallback: IANA bootstrap → registry RDAP directly.
  try {
    const kind = !isIP ? 'dns' : query.includes(':') ? 'ipv6' : 'ipv4';
    const services = await fetchRdapBootstrap(kind, signal);
    const base = rdapBootstrapBase(services, query, isIP);
    if (base) return await fetchRdapFrom(`${base}${path}/${encodeURIComponent(query)}`, query, isIP, signal);
  } catch (e: any) {
    if (signal?.aborted || e?.name === 'AbortError') throw e;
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
 */
export async function fetchSslInfo(domain: string): Promise<SslInfo> {
  // Primary: Cert Spotter issuances API (CORS-enabled, rate-limited when unauthenticated)
  try {
    const data = await fetchCertSpotterIssuances(domain);
    const cert = selectSslCert(data, domain);
    if (cert) return cert;
    throw new Error('empty');
  } catch (primaryErr: any) {
    // Fallback: crt.sh (CORS-enabled, can be slow)
    try {
      const res = await fetchWithTimeout(
        `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`,
        15000,
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const cert = selectCrtShCert(Array.isArray(data) ? data : [], domain);
      if (cert) return cert;
      throw new Error('empty');
    } catch {
      if (primaryErr?.message === 'rate-limited') {
        throw new Error('Certificate lookup is rate-limited right now — try again in a minute.');
      }
      throw new Error('No certificate found in public CT logs for this domain.');
    }
  }
}

async function fetchTxtRecords(name: string): Promise<string[] | null> {
  try {
    const res = await fetchWithTimeout(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=TXT`,
      5000,
    );
    if (!res.ok) return null;
    const data = await res.json();
    if (typeof data?.Status === 'number' && data.Status !== 0 && data.Status !== 3) return null;
    if (!Array.isArray(data.Answer)) return [];
    return data.Answer.filter((a: any) => a?.type === 16).map((a: any) =>
      String(a?.data || '').replace(/"\s+"/g, '').replace(/^"|"$/g, ''),
    );
  } catch {
    return null; // unknown is not the same as missing
  }
}

/** SPF + DMARC + DKIM (common selectors) + CAA summary for a domain. */
export async function fetchDnsSecurity(
  domain: string,
  txtRecords: string[],
  caaRaw: string[],
): Promise<DnsSecurityData> {
  const [dmarcTxt, ...dkimResults] = await Promise.all([
    fetchTxtRecords(`_dmarc.${domain}`),
    ...DKIM_SELECTORS.map(async (selector) => {
      const records = await fetchTxtRecords(`${selector}._domainkey.${domain}`);
      return {
        selector,
        known: records !== null,
        record: records ? parseDkimRecord(records) : null,
      };
    }),
  ]);

  const found = dkimResults.filter((r) => r.record);
  const dkimKnown = dkimResults.some((r) => r.known);
  const caa = caaRaw.map(parseCaaRecord);
  const issue = caa.find((c) => c.tag === 'issue');

  return {
    spf: parseSpf(txtRecords),
    dmarc: dmarcTxt === null
      ? { status: 'unknown', detail: 'DMARC lookup failed — status unknown.', detailKey: 'dmarc-unknown' }
      : parseDmarc(dmarcTxt),
    dkim: {
      status: found.length > 0 ? 'pass' : dkimKnown ? 'missing' : 'unknown',
      record: found[0]?.record || undefined,
      detail:
        found.length > 0
          ? `DKIM key found for selector(s): ${found.map((f) => f.selector).join(', ')}.`
          : dkimKnown
            ? `No DKIM key found for common selectors (${DKIM_SELECTORS.join(', ')}). A custom selector may still exist.`
            : 'DKIM lookup failed — status unknown.',
      detailKey: found.length > 0 ? 'dkim-pass' : dkimKnown ? 'dkim-missing' : 'dkim-unknown',
      detailValue: found.length > 0 ? found.map((f) => f.selector).join(', ') : DKIM_SELECTORS.join(', '),
      selectorsChecked: DKIM_SELECTORS,
      foundSelectors: found.map((f) => f.selector),
    },
    caa:
      caa.length > 0
        ? {
            status: 'pass',
            record: caaRaw.join(' | '),
            detail: issue
              ? `CAA restricts certificate issuance to: ${issue.value}.`
              : 'CAA records present.',
            detailKey: issue ? 'caa-restricted' : 'caa-present',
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
   Verified 2026-12-12 with Origin-header curl tests (Access-Control-Allow-Origin: *):
   Google, Cloudflare, AliDNS, DNS.SB. Quad9 dropped (RFC 8484 binary/HTTP2 only,
   no JSON API); AdGuard/NextDNS/doh.pub dropped (no CORS header). */
import type { PropagationResult } from './proLogic.ts';
import { extractSubdomains } from './proLogic.ts';

export const DOH_RESOLVERS: { name: string; url: (name: string, type: string) => string }[] = [
  { name: 'Google', url: (n, t) => `https://dns.google/resolve?name=${encodeURIComponent(n)}&type=${t}` },
  { name: 'Cloudflare', url: (n, t) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(n)}&type=${t}` },
  { name: 'AliDNS', url: (n, t) => `https://dns.alidns.com/resolve?name=${encodeURIComponent(n)}&type=${t}` },
  { name: 'DNS.SB', url: (n, t) => `https://doh.dns.sb/dns-query?name=${encodeURIComponent(n)}&type=${t}` },
];

const TYPE_CODES: Record<string, number> = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, CAA: 257,
};

export async function fetchPropagation(domain: string, type: string): Promise<PropagationResult[]> {
  const code = TYPE_CODES[type];
  if (!code) {
    return DOH_RESOLVERS.map((resolver) => ({ resolver: resolver.name, answers: null, error: 'Unsupported record type' }));
  }
  return Promise.all(
    DOH_RESOLVERS.map(async (resolver): Promise<PropagationResult> => {
      try {
        const res = await fetchWithTimeout(resolver.url(domain, type), 7000, {
          headers: { accept: 'application/dns-json' },
        });
        if (!res.ok) return { resolver: resolver.name, answers: null, error: `HTTP ${res.status}` };
        const data = await res.json();
        if (typeof data?.Status === 'number' && data.Status !== 0 && data.Status !== 3) {
          return { resolver: resolver.name, answers: null, error: `DNS status ${data.Status}` };
        }
        const answers = Array.isArray(data.Answer)
          ? data.Answer.filter((a: any) => a?.type === code && typeof a?.data === 'string').map((a: any) => a.data)
          : [];
        return { resolver: resolver.name, answers };
      } catch (e: any) {
        return {
          resolver: resolver.name,
          answers: null,
          error: e?.name === 'AbortError' ? 'Timed out' : 'Request failed',
        };
      }
    }),
  );
}

/* ---------- Subdomains from CT logs (shares Cert Spotter cache with SSL) ---------- */
const certSpotterCache = new Map<string, { at: number; promise: Promise<any[]> }>();
const CERT_SPOTTER_TTL_MS = 10 * 60 * 1000;

export function fetchCertSpotterIssuances(domain: string): Promise<any[]> {
  const key = domain.toLowerCase();
  const cached = certSpotterCache.get(key);
  if (cached && Date.now() - cached.at < CERT_SPOTTER_TTL_MS) return cached.promise;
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
  return promise;
}

export async function fetchSubdomains(domain: string): Promise<string[]> {
  try {
    const issuances = await fetchCertSpotterIssuances(domain);
    const names = issuances.flatMap((i: any) => (Array.isArray(i?.dns_names) ? i.dns_names : []));
    const found = extractSubdomains(names, domain);
    if (found.length > 0) return found;
    throw new Error('empty'); // crt.sh may still have names
  } catch (primaryErr: any) {
    // crt.sh fallback (CORS-enabled, can be slow)
    try {
      const res = await fetchWithTimeout(
        `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`,
        20000,
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const names = (Array.isArray(data) ? data : []).flatMap((e: any) =>
        String(e?.name_value || '').split('\n'),
      );
      return extractSubdomains(names, domain);
    } catch {
      if (primaryErr?.message === 'empty') return [];
      if (primaryErr?.message === 'rate-limited') {
        throw new Error('CT lookup is rate-limited right now — try again in a minute.');
      }
      throw new Error('Could not load certificate-transparency data for this domain.');
    }
  }
}

/* ---------- Visitor IPv4 / IPv6 ---------- */
export async function fetchVisitorIps(): Promise<{ ipv4: string | null; ipv6: string | null }> {
  const get = async (url: string, family: 4 | 6): Promise<string | null> => {
    try {
      const res = await fetchWithTimeout(url, 6000);
      if (!res.ok) return null;
      const data = await res.json();
      if (typeof data?.ip !== 'string') return null;
      const ip = data.ip.trim();
      const valid = family === 4
        ? /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(ip)
        : isValidIpv6(ip.toLowerCase());
      return valid ? ip : null;
    } catch {
      return null;
    }
  };
  const [ipv4, ipv6] = await Promise.all([
    get('https://api4.ipify.org?format=json', 4),
    get('https://api6.ipify.org?format=json', 6),
  ]);
  return { ipv4, ipv6 };
}
