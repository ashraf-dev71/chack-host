import type { DnsSecurityData, RdapInfo, SslInfo } from '../types';
import {
  parseCaaRecord,
  parseDkimRecord,
  parseDmarc,
  parseRdapDomain,
  parseRdapIp,
  parseSoaRecord,
  parseSpf,
  parseSrvRecord,
  selectCrtShCert,
  selectSslCert,
} from './proLogic';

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
): Promise<Response> {
  const controller = new AbortController();
  // Keep the timer armed after headers arrive so a stalled response body
  // (res.json()/res.text()) also times out instead of hanging the card.
  setTimeout(() => controller.abort(), timeoutMs);
  return fetch(url, { ...init, signal: controller.signal });
}

/** WHOIS via RDAP (rdap.org bootstrap redirects to the registry; CORS-enabled). */
export async function fetchRdap(query: string, isIP: boolean): Promise<RdapInfo> {
  const path = isIP ? 'ip' : 'domain';
  const res = await fetchWithTimeout(
    `https://rdap.org/${path}/${encodeURIComponent(query)}`,
    10000,
    { headers: { accept: 'application/rdap+json' } },
  );
  if (res.status === 404) {
    throw new Error(
      isIP
        ? 'No RDAP record found for this IP.'
        : 'No RDAP record found — this TLD may not publish RDAP, or the domain is not registered.',
    );
  }
  if (!res.ok) throw new Error(`RDAP lookup failed (HTTP ${res.status}).`);
  const data = await res.json();
  if (!data || typeof data !== 'object' || data.errorCode) {
    throw new Error('RDAP registry returned no usable record for this query.');
  }
  return isIP ? parseRdapIp(data, query) : parseRdapDomain(data, query);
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

async function fetchTxtRecords(name: string): Promise<string[]> {
  try {
    const res = await fetchWithTimeout(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=TXT`,
      5000,
    );
    if (!res.ok) return [];
    const data = await res.json();
    if (!Array.isArray(data.Answer)) return [];
    return data.Answer.filter((a: any) => a.type === 16).map((a: any) =>
      String(a.data || '').replace(/"\s+"/g, '').replace(/^"|"$/g, ''),
    );
  } catch {
    return [];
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
    ...DKIM_SELECTORS.map(async (selector) => ({
      selector,
      record: parseDkimRecord(await fetchTxtRecords(`${selector}._domainkey.${domain}`)),
    })),
  ]);

  const found = dkimResults.filter((r) => r.record);
  const caa = caaRaw.map(parseCaaRecord);
  const issue = caa.find((c) => c.tag === 'issue');

  return {
    spf: parseSpf(txtRecords),
    dmarc: parseDmarc(dmarcTxt),
    dkim: {
      status: found.length > 0 ? 'pass' : 'missing',
      record: found[0]?.record || undefined,
      detail:
        found.length > 0
          ? `DKIM key found for selector(s): ${found.map((f) => f.selector).join(', ')}.`
          : `No DKIM key found for common selectors (${DKIM_SELECTORS.join(', ')}). A custom selector may still exist.`,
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
          }
        : {
            status: 'missing',
            detail: 'No CAA record — any certificate authority may issue for this domain.',
          },
    dnssecNote: 'See the WHOIS / RDAP card for DNSSEC delegation status.',
  };
}

export { parseSoaRecord, parseSrvRecord, parseCaaRecord };

/* ---------- DNS propagation across public DoH resolvers ----------
   Verified 2026-12-12 with Origin-header curl tests (Access-Control-Allow-Origin: *):
   Google, Cloudflare, AliDNS, DNS.SB. Quad9 dropped (RFC 8484 binary/HTTP2 only,
   no JSON API); AdGuard/NextDNS/doh.pub dropped (no CORS header). */
import type { PropagationResult } from './proLogic';
import { extractSubdomains } from './proLogic';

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
          ? data.Answer.filter((a: any) => !code || a.type === code).map((a: any) => String(a.data))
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
const certSpotterCache = new Map<string, Promise<any[]>>();

export function fetchCertSpotterIssuances(domain: string): Promise<any[]> {
  const key = domain.toLowerCase();
  if (!certSpotterCache.has(key)) {
    if (certSpotterCache.size >= 30) {
      const oldest = certSpotterCache.keys().next().value;
      if (oldest) certSpotterCache.delete(oldest);
    }
    certSpotterCache.set(
      key,
      (async () => {
        const res = await fetchWithTimeout(
          `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`,
          12000,
        );
        if (res.status === 429) throw new Error('rate-limited');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        return Array.isArray(data) ? data : [];
      })().catch((e) => {
        certSpotterCache.delete(key);
        throw e;
      }),
    );
  }
  return certSpotterCache.get(key)!;
}

export async function fetchSubdomains(domain: string): Promise<string[]> {
  try {
    const issuances = await fetchCertSpotterIssuances(domain);
    const names = issuances.flatMap((i: any) => (Array.isArray(i?.dns_names) ? i.dns_names : []));
    return extractSubdomains(names, domain);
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
      if (primaryErr?.message === 'rate-limited') {
        throw new Error('CT lookup is rate-limited right now — try again in a minute.');
      }
      throw new Error('Could not load certificate-transparency data for this domain.');
    }
  }
}

/* ---------- Visitor IPv4 / IPv6 ---------- */
export async function fetchVisitorIps(): Promise<{ ipv4: string | null; ipv6: string | null }> {
  const get = async (url: string): Promise<string | null> => {
    try {
      const res = await fetchWithTimeout(url, 6000);
      if (!res.ok) return null;
      const data = await res.json();
      return typeof data?.ip === 'string' ? data.ip : null;
    } catch {
      return null;
    }
  };
  const [ipv4, ipv6] = await Promise.all([
    get('https://api4.ipify.org?format=json'),
    get('https://api6.ipify.org?format=json'),
  ]);
  return { ipv4, ipv6 };
}
