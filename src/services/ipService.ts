import type { IPDetails, CloudflareTrace, LatencyTestResult, ClientDeviceInfo, DomainDNSData, BulkLiteResult } from '../types.ts';
import {
  dedupeInFlight, dohJsonQuery, fetchDnsSecurity, fetchRdap, fetchWithTimeout,
  parseCaaRecord, parseSoaRecord, parseSrvRecord, withCallerAbort,
} from './proService.ts';
import {
  buildSecuritySignals, callingCodeForCountry, classifyIpAddress,
  currencyCodeForCountry, isNullMx, isValidIpv6, LookupError,
  nonPublicIpMessage, normalizeIpAddress, normalizeTxtRecords, parseAsnNumber,
  parseUserAgent, sanitizeInput,
} from './proLogic.ts';

export { sanitizeInput, isValidIpv6 } from './proLogic.ts';

// Common Cloudflare datacenter (colo) IATA airport codes mapped to city/country
const CLOUDFLARE_COLO_MAP: Record<string, string> = {
  SIN: 'Singapore',
  DHK: 'Dhaka, Bangladesh',
  BKK: 'Bangkok, Thailand',
  KUL: 'Kuala Lumpur, Malaysia',
  HKG: 'Hong Kong',
  NRT: 'Tokyo (Narita), Japan',
  HND: 'Tokyo (Haneda), Japan',
  KIX: 'Osaka, Japan',
  ICN: 'Seoul, South Korea',
  DEL: 'Delhi, India',
  BOM: 'Mumbai, India',
  MAA: 'Chennai, India',
  BLR: 'Bengaluru, India',
  CCU: 'Kolkata, India',
  LHR: 'London (Heathrow), UK',
  LGW: 'London (Gatwick), UK',
  AMS: 'Amsterdam, Netherlands',
  FRA: 'Frankfurt, Germany',
  CDG: 'Paris (Charles de Gaulle), France',
  MAD: 'Madrid, Spain',
  ZRH: 'Zurich, Switzerland',
  ARN: 'Stockholm, Sweden',
  WAW: 'Warsaw, Poland',
  SJC: 'San Jose, CA, USA',
  LAX: 'Los Angeles, CA, USA',
  SFO: 'San Francisco, CA, USA',
  ORD: 'Chicago, IL, USA',
  DFW: 'Dallas, TX, USA',
  IAD: 'Washington DC / Ashburn, VA, USA',
  EWR: 'Newark, NJ, USA',
  JFK: 'New York (JFK), USA',
  MIA: 'Miami, FL, USA',
  SEA: 'Seattle, WA, USA',
  ATL: 'Atlanta, GA, USA',
  YYZ: 'Toronto, Canada',
  YVR: 'Vancouver, Canada',
  SYD: 'Sydney, Australia',
  MEL: 'Melbourne, Australia',
  GRU: 'São Paulo, Brazil',
  JNB: 'Johannesburg, South Africa',
  DXB: 'Dubai, UAE',
  DOH: 'Doha, Qatar',
};

const asString = (value: unknown): string | undefined =>
  typeof value === 'string' && value.trim() ? value.trim() : undefined;
const asNumberInRange = (value: unknown, min: number, max: number): number | null => {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) && n >= min && n <= max ? n : null;
};
/** Coordinates are a pair: one missing/invalid half means both unknown —
 *  never a fabricated 0,0 pin in the Gulf of Guinea. */
const asCoordinates = (lat: unknown, lng: unknown): { latitude: number | null; longitude: number | null } => {
  const latitude = asNumberInRange(lat, -90, 90);
  const longitude = asNumberInRange(lng, -180, 180);
  // Exact 0,0 is the classic provider "unknown" sentinel (Gulf of Guinea),
  // not a pinpoint — treat the pair as unknown.
  return latitude === null || longitude === null || (latitude === 0 && longitude === 0)
    ? { latitude: null, longitude: null }
    : { latitude, longitude };
};
const isIpv4 = (value: string) =>
  /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(value);
const isIpAddress = (value: unknown): value is string =>
  typeof value === 'string' && (isIpv4(value.trim()) || isValidIpv6(value.trim().toLowerCase()));

/** Provider flag image URL: https only, real public host, no credentials.
 *  Anything else is dropped (emoji flag remains) — never load a
 *  provider-supplied http/private/LAN URL into the page. */
const validFlagUrl = (value: unknown): string | undefined => {
  const raw = asString(value);
  if (!raw) return undefined;
  try {
    const url = new URL(raw);
    if (url.protocol !== 'https:' || url.username || url.password) return undefined;
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!host.includes('.') && !host.includes(':')) return undefined;
    if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return undefined;
    if ((isIpv4(host) || isValidIpv6(host)) && classifyIpAddress(host) !== 'public') return undefined;
    return url.toString();
  } catch {
    return undefined;
  }
};

/**
 * Fetch Cloudflare trace directly from edge.
 * Single primary endpoint; fallbacks only on failure (was a 3-way race
 * burning three requests). Latency is measured and cached 60s so the
 * latency card reuses it instead of fetching Cloudflare again.
 */
let lastTrace: { at: number; trace: CloudflareTrace } | null = null;
export const CLOUDFLARE_TRACE_CACHE_MS = 60 * 1000;

export function getCachedCloudflareTrace(): CloudflareTrace | null {
  if (!lastTrace || Date.now() - lastTrace.at >= CLOUDFLARE_TRACE_CACHE_MS) return null;
  return { ...lastTrace.trace, cached: true };
}

export function fetchCloudflareTrace(
  opts: { signal?: AbortSignal; force?: boolean } = {},
): Promise<CloudflareTrace | null> {
  if (opts.signal?.aborted) return Promise.reject(new DOMException('Aborted', 'AbortError'));
  if (!opts.force) {
    const cached = getCachedCloudflareTrace();
    if (cached) return Promise.resolve(cached);
  }
  // Concurrent callers (dashboard + latency card) share one trace run.
  return withCallerAbort(dedupeInFlight('cloudflare-trace', fetchCloudflareTraceInner), opts.signal);
}

async function fetchCloudflareTraceInner(): Promise<CloudflareTrace | null> {
  const endpoints = [
    'https://cloudflare.com/cdn-cgi/trace',
    'https://1.1.1.1/cdn-cgi/trace',
    'https://one.one.one.one/cdn-cgi/trace',
  ];
  for (const url of endpoints) {
    const started = performance.now();
    try {
      const res = await fetchWithTimeout(url, 4000, { cache: 'no-store' });
      if (!res.ok) continue;
      const trace = parseCloudflareTraceText(await res.text());
      // A garbage 200 (captive portal / proxy page) must not be accepted.
      if (!trace.ip || !(trace.colo || trace.fl || trace.h)) continue;
      trace.latencyMs = Math.round(performance.now() - started);
      trace.endpoint = url;
      trace.ipFamily = trace.ip.includes(':') ? 'IPv6' : 'IPv4';
      trace.ipv4 = trace.ipFamily === 'IPv4' ? trace.ip : null;
      trace.ipv6 = trace.ipFamily === 'IPv6' ? trace.ip : null;
      trace.cached = false;
      lastTrace = { at: Date.now(), trace };
      return trace;
    } catch {
      // try the next endpoint
    }
  }
  return null;
}

function parseCloudflareTraceText(text: string): CloudflareTrace {
  const result: Record<string, string> = {};
  const lines = text.trim().split('\n');
  for (const line of lines) {
    const idx = line.indexOf('=');
    if (idx > 0) {
      const key = line.slice(0, idx).trim();
      const val = line.slice(idx + 1).trim();
      result[key] = val;
    }
  }

  const trace: CloudflareTrace = {
    fl: result['fl'],
    h: result['h'],
    ip: result['ip'],
    ts: result['ts'],
    visit_scheme: result['visit_scheme'],
    uag: result['uag'],
    colo: result['colo'],
    coloCity: result['colo'] ? CLOUDFLARE_COLO_MAP[result['colo']] || result['colo'] : undefined,
    http: result['http'],
    loc: result['loc'],
    tls: result['tls'],
    tlsVersion: result['tls'],
    sni: result['sni'],
    warp: result['warp'],
    gateway: result['gateway'],
    rbi: result['rbi'],
    kex: result['kex'],
  };

  return trace;
}

/**
 * Sanitize user input to extract clean domain or IP (strip http://, https://, paths, ports)
 */
/**
 * Resolve domain name to IP addresses using public DNS-over-HTTPS (Google & Cloudflare)
 */
export async function resolveDomainToIP(
  domain: string, signal?: AbortSignal,
): Promise<{ primaryIP: string; allIPs: string[]; ipv4: string[]; ipv6: string[] }> {
  // Shared DoH fallback Cloudflare -> Google -> AliDNS per query.
  const query = async (type: 'A' | 'AAAA') => {
    const result = await dohJsonQuery(domain, type, { signal, timeoutMs: 4500 });
    if (!result.ok) return { ips: [] as string[], nxdomain: false, responded: false };
    if (result.rcode === 3) return { ips: [] as string[], nxdomain: true, responded: true };
    const code = type === 'A' ? 1 : 28;
    const ips = (Array.isArray(result.data?.Answer) ? result.data.Answer : [])
      .filter((ans: any) => ans?.type === code && typeof ans?.data === 'string')
      .map((ans: any) => String(ans.data))
      .filter((ip: string) => type === 'A' ? isIpv4(ip) : isValidIpv6(ip));
    return { ips, nxdomain: false, responded: true };
  };
  const [a, aaaa] = await Promise.all([query('A'), query('AAAA')]);
  if (a.nxdomain || aaaa.nxdomain) {
    throw new LookupError('nxdomain',
      `Domain "${domain}" does not exist (NXDOMAIN). Please check the spelling.`);
  }
  // allIPs keeps legacy semantics (A records, or AAAA for v6-only) so
  // existing "All A-Records" UI stays truthful; ipv4/ipv6 carry both
  // families for dual-stack explanation.
  const allIPs = a.ips.length ? a.ips : aaaa.ips;
  if (allIPs.length) {
    return { primaryIP: allIPs[0], allIPs, ipv4: a.ips, ipv6: aaaa.ips };
  }
  if (a.responded || aaaa.responded) {
    throw new LookupError('no-address-records',
      `Domain "${domain}" exists but has no A or AAAA address records, so there is no IP to look up.`);
  }
  // Nobody answered: the domain may be perfectly fine — say so honestly
  // instead of "verify the domain name".
  throw new LookupError('resolvers-unreachable',
    `Could not reach DNS resolvers to look up "${domain}". The domain may be fine — check your connection and retry.`);
}

/**
 * Fetch comprehensive DNS records for a domain (A, AAAA, MX, TXT, NS, CNAME, SOA, SRV, CAA)
 */
export async function fetchDomainDNSData(
  domain: string, signal?: AbortSignal,
): Promise<DomainDNSData> {
  const types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'SRV', 'CAA'];
  const dns: DomainDNSData = {
    domain,
    a: [],
    aaaa: [],
    mx: [],
    ns: [],
    txt: [],
    cname: [],
    soa: [],
    srv: [],
    caa: [],
  };

  // A failed type is UNKNOWN, never "0 records": track it so SPF/CAA
  // verdicts and the email score cannot penalise a failed lookup.
  const unknownTypes: string[] = [];
  let nxdomain = false;
  // Shared DoH fallback Cloudflare -> Google -> AliDNS per type (was
  // Google-only: one outage blanked the whole dashboard DNS card).
  const results = await Promise.allSettled(
    types.map(async (t) => {
      const result = await dohJsonQuery(domain, t, { signal, timeoutMs: 4000 });
      if (!result.ok) throw new Error(result.error || 'DoH lookup failed');
      if (result.rcode === 3) return { type: t, answers: [], nxdomain: true };
      return {
        type: t,
        answers: Array.isArray(result.data?.Answer) ? result.data.Answer : [],
        nxdomain: false,
      };
    })
  );

  results.forEach((r, i) => {
    if (r.status === 'rejected') unknownTypes.push(types[i]);
    if (r.status === 'fulfilled') {
      const { type, answers } = r.value;
      if (r.value.nxdomain) nxdomain = true;
      if (type === 'A') dns.a = answers.filter((a: any) => a?.type === 1 && typeof a?.data === 'string').map((a: any) => a.data);
      if (type === 'AAAA') dns.aaaa = answers.filter((a: any) => a?.type === 28 && typeof a?.data === 'string').map((a: any) => a.data);
      if (type === 'MX') {
        dns.mx = answers
          .filter((a: any) => a?.type === 15 && typeof a?.data === 'string')
          .map((a: any) => {
            const parts = String(a.data || '').trim().split(/\s+/);
            if (parts.length > 1 && !isNaN(Number(parts[0]))) {
              return { priority: Number(parts[0]), host: parts.slice(1).join(' ') };
            }
            return { host: String(a.data || '') };
          });
      }
      if (type === 'NS') dns.ns = answers.filter((a: any) => a?.type === 2 && typeof a?.data === 'string').map((a: any) => a.data);
      if (type === 'TXT') dns.txt = normalizeTxtRecords(
        answers.filter((a: any) => a?.type === 16).map((a: any) => String(a?.data || '')),
      );
      if (type === 'CNAME') dns.cname = answers.filter((a: any) => a?.type === 5 && typeof a?.data === 'string').map((a: any) => a.data);
      if (type === 'SOA') dns.soa = answers.filter((a: any) => a?.type === 6).map((a: any) => parseSoaRecord(String(a?.data || '')));
      if (type === 'SRV') dns.srv = answers.filter((a: any) => a?.type === 33).map((a: any) => parseSrvRecord(String(a?.data || '')));
      if (type === 'CAA') dns.caa = answers.filter((a: any) => a?.type === 257).map((a: any) => parseCaaRecord(String(a?.data || '')));
    }
  });

  dns.unknownTypes = unknownTypes;
  dns.nxdomain = nxdomain;
  dns.nullMx = isNullMx(dns.mx);

  // Email / issuance security summary (SPF, DMARC, DKIM common selectors, CAA).
  // Failed TXT/CAA lookups pass null so SPF/CAA report unknown, not missing.
  try {
    dns.security = await fetchDnsSecurity(
      domain,
      unknownTypes.includes('TXT') ? null : dns.txt,
      unknownTypes.includes('CAA') ? null : (dns.caa || []).map((c) => c.raw),
      { signal },
    );
  } catch {
    // ignore
  }

  return dns;
}

/**
 * Live host HTTP / HTTPS connectivity probe and round-trip ping latency
 */
export async function probeHostHttp(
  domain: string, signal?: AbortSignal,
): Promise<{
  online: boolean;
  state: 'responded' | 'unreachable' | 'unknown';
  latencyMs: number;
  protocol: string;
  probePath?: string;
  attempts?: number;
}> {
  // A no-cors probe only proves "something answered" — the HTTP status is
  // invisible (404/500/captive portal all resolve). `state:'responded'`
  // is the honest verdict; `online` is kept for compatibility and must be
  // labelled "responded", not plain "Online".
  // Two HTTPS paths before giving up: /favicon.ico, then '/' (some hosts
  // block/reset favicon requests but serve the root fine).
  let attempts = 0;
  for (const path of ['/favicon.ico', '/']) {
    if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
    attempts++;
    const start = performance.now();
    try {
      await fetchWithTimeout(`https://${domain}${path}`, 3500, {
        mode: 'no-cors',
        cache: 'no-store',
      }, signal);
      return {
        online: true, state: 'responded',
        latencyMs: Math.round(performance.now() - start), protocol: 'HTTPS',
        probePath: path, attempts,
      };
    } catch (e: any) {
      if (signal?.aborted) throw e;
      // try the next path
    }
  }
  // An http:// fallback from an https page is blocked as mixed content, so
  // only try it when this page itself is served over http.
  if (typeof window !== 'undefined' && window.location.protocol === 'http:') {
    attempts++;
    const start2 = performance.now();
    try {
      await fetchWithTimeout(`http://${domain}/`, 3000,
        { mode: 'no-cors', cache: 'no-store' }, signal);
      return {
        online: true, state: 'responded',
        latencyMs: Math.round(performance.now() - start2), protocol: 'HTTP',
        probePath: '/', attempts,
      };
    } catch (e: any) {
      if (signal?.aborted) throw e;
    }
  }
  // No answer could mean down, bad TLS, or blocked — unknown, and the
  // latency is not a measured 0ms.
  return { online: false, state: 'unknown', latencyMs: 0, protocol: 'Unreachable', attempts };
}

/**
 * Reverse DNS (PTR) lookup for an IP address
 */
export async function resolveReverseDNS(
  ip: string, signal?: AbortSignal,
): Promise<string | null | undefined> {
  if (!ip) return undefined;
  let ptrQuery: string;
  if (ip.includes(':')) {
    const expanded = expandIpv6(ip);
    if (!expanded) return undefined;
    ptrQuery = `${expanded.replace(/:/g, '').split('').reverse().join('.')}.ip6.arpa`;
  } else {
    const parts = ip.split('.');
    if (parts.length !== 4) return undefined;
    ptrQuery = `${parts.reverse().join('.')}.in-addr.arpa`;
  }
  // Shared DoH fallback Cloudflare -> Google -> AliDNS (was Google-only).
  const result = await dohJsonQuery(ptrQuery, 'PTR', { signal, timeoutMs: 4000 });
  if (!result.ok) return undefined; // unknown — do not penalise the email score
  const answers = (Array.isArray(result.data?.Answer) ? result.data.Answer : [])
    .filter((a: any) => a?.type === 12 && typeof a?.data === 'string');
  if (answers.length > 0) {
    return String(answers[0].data || '').replace(/\.$/, '') || null;
  }
  return null; // lookup worked, no PTR record
}

function expandIpv6(ip: string): string | null {
  let value = ip.toLowerCase();
  const last = value.split(':').pop() || '';
  if (last.includes('.')) {
    const v4 = last.split('.').map(Number);
    if (v4.length !== 4 || v4.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    const hex = ((v4[0] << 8) | v4[1]).toString(16).padStart(4, '0') +
      ((v4[2] << 8) | v4[3]).toString(16).padStart(4, '0');
    value = `${value.slice(0, value.length - last.length)}${hex.slice(0, 4)}:${hex.slice(4)}`;
  }
  const [left, right] = value.split('::');
  const leftParts = left ? left.split(':').filter(Boolean) : [];
  const rightParts = right ? right.split(':').filter(Boolean) : [];
  if (!value.includes('::') && leftParts.length !== 8) return null;
  const missing = 8 - leftParts.length - rightParts.length;
  if (missing < 0) return null;
  const groups = [...leftParts, ...Array(missing).fill('0'), ...rightParts];
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => g.padStart(4, '0')).join(':');
}

/**
 * Fetch IP details using ipwho.is (Free, CORS enabled, no key required, comprehensive)
 * with graceful fallback to freeipapi.com.
 * Automatically resolves domain names to IP addresses first and fetches full DNS records!
 */
type GeoPartial = Omit<IPDetails, 'queriedDomain' | 'resolvedIPs' | 'dnsData' | 'hostname'> & {
  hostname?: string;
};

async function tryIpwho(targetIP: string, signal?: AbortSignal): Promise<GeoPartial | null> {
  const url = targetIP ? `https://ipwho.is/${encodeURIComponent(targetIP)}` : 'https://ipwho.is/';
  const res = await fetchWithTimeout(url, 6000, undefined, signal);
  if (!res.ok) return null;
  const data = await res.json();
  if (!data || typeof data !== 'object') return null;
  if (data.success === false) {
    // Provider explicitly refused (e.g. "Reserved range") — surface that
    // diagnosis instead of discarding it into a generic network error.
    const message = asString(data.message) || '';
    if (/reserved|private|invalid/i.test(message) && targetIP) {
      throw new LookupError('non-public-ip',
        `${nonPublicIpMessage(targetIP)} (Provider: ${message}.)`);
    }
    return null;
  }
  if (!isIpAddress(data.ip)) return null;
  const ip = data.ip.trim();
  if (targetIP && normalizeIpAddress(ip) !== normalizeIpAddress(targetIP)) return null;
  const countryCode = asString(data.country_code) || '';
  // Currency/calling fallback from the provider-reported country when
  // the provider omits them (the "Currency N/A" bug). Reference data,
  // not a guess about the IP.
  const currencyCode = asString(data.currency?.code) || currencyCodeForCountry(countryCode);
  const connectionType = asString(data.connection?.type);
  return {
    ip,
    type: ip.includes(':') ? 'IPv6' : 'IPv4',
    city: asString(data.city) || 'Unknown',
    region: asString(data.region) || 'Unknown',
    regionCode: asString(data.region_code),
    country: asString(data.country) || 'Unknown',
    countryCode,
    countryFlag: asString(data.flag?.emoji) || getFlagEmoji(asString(data.country_code)),
    countryFlagSvg: validFlagUrl(data.flag?.img),
    continent: asString(data.continent) || 'Unknown',
    continentCode: asString(data.continent_code),
    postal: asString(data.postal),
    ...asCoordinates(data.latitude, data.longitude),
    timezone: {
      id: asString(data.timezone?.id) || 'Unknown',
      abbr: asString(data.timezone?.abbr),
      offset: typeof data.timezone?.offset === 'number' || typeof data.timezone?.offset === 'string' ? data.timezone.offset : undefined,
      utc: asString(data.timezone?.utc),
      currentTime: asString(data.timezone?.current_time),
    },
    callingCode: asString(data.calling_code)?.replace(/^\+/, '') || callingCodeForCountry(countryCode),
    capital: asString(data.capital),
    currency: currencyCode ? {
      code: currencyCode,
      name: asString(data.currency?.name) || currencyFromCode(currencyCode)?.name || '',
      symbol: asString(data.currency?.symbol) || currencyFromCode(currencyCode)?.symbol || '',
    } : undefined,
    connection: {
      asn: parseAsnNumber(data.connection?.asn) ?? undefined,
      org: asString(data.connection?.org),
      isp: asString(data.connection?.isp),
      domain: asString(data.connection?.domain),
      type: connectionType,
    },
    // Provider verdicts when present; ASN-type/hosting signals always
    // classified and labelled. Proxy/VPN/Tor are never heuristic-faked.
    security: buildSecuritySignals({
      provider: {
        isProxy: typeof data.security?.proxy === 'boolean' ? data.security.proxy : undefined,
        isVpn: typeof data.security?.vpn === 'boolean' ? data.security.vpn : undefined,
        isTor: typeof data.security?.tor === 'boolean' ? data.security.tor : undefined,
        isHosting: typeof data.security?.hosting === 'boolean' ? data.security.hosting : undefined,
      },
      asn: data.connection?.asn,
      org: asString(data.connection?.org),
      isp: asString(data.connection?.isp),
      domain: asString(data.connection?.domain),
      connectionType,
    }),
    source: 'ipwho.is',
    fetchedAt: new Date().toISOString(),
  };
}

/** Currency name/symbol for an ISO code from the platform's own Intl data
 *  (e.g. USD -> "US Dollar" / "$") — standard reference data, never a guess
 *  about the IP itself. Returns undefined for a malformed code. */
function currencyFromCode(rawCode: unknown): IPDetails['currency'] {
  const code = asString(rawCode)?.toUpperCase();
  if (!code || !/^[A-Z]{3}$/.test(code)) return undefined;
  let name = '';
  let symbol = '';
  try {
    name = new Intl.DisplayNames(['en'], { type: 'currency' }).of(code) || '';
  } catch { /* unknown code: name stays empty, code still shown */ }
  try {
    symbol = new Intl.NumberFormat('en', { style: 'currency', currency: code })
      .formatToParts(0).find((part) => part.type === 'currency')?.value || '';
  } catch { /* symbol stays empty */ }
  return { code, name, symbol };
}

async function tryFreeIpapi(targetIP: string, signal?: AbortSignal): Promise<GeoPartial | null> {
  // Free tier lives on the free. subdomain with the /api/v1/ path; the apex
  // domain only redirects there.
  const url = targetIP
    ? `https://free.freeipapi.com/api/v1/json/${encodeURIComponent(targetIP)}`
    : 'https://free.freeipapi.com/api/v1/json';
  const res = await fetchWithTimeout(url, 6000, undefined, signal);
  if (!res.ok) return null;
  const data = await res.json();
  if (!data || typeof data !== 'object' || !isIpAddress(data.ipAddress)) return null;
  const ip = data.ipAddress.trim();
  // Never present the visitor's own IP as the searched target.
  if (targetIP && normalizeIpAddress(ip) !== normalizeIpAddress(targetIP)) return null;
  // Country-level lists: currencies[0] is the primary currency (USD before
  // the USN/USS fund codes), phoneCodes[0] the calling code. timeZones lists
  // EVERY zone in the country, so only a single-zone country (e.g. BD ->
  // Asia/Dhaka) may claim it; for the US it would be a wrong guess, and
  // Unknown beats wrong. Legacy singular fields are still honoured.
  const zones = Array.isArray(data.timeZones)
    ? data.timeZones.map(asString).filter(Boolean) as string[]
    : [];
  const phoneCode = Array.isArray(data.phoneCodes) ? data.phoneCodes[0] : undefined;
  const countryCode = asString(data.countryCode) || '';
  const connectionType = asString(data.connectionType) || asString(data.usageType);
  return {
    ip,
    type: ip.includes(':') ? 'IPv6' : 'IPv4',
    city: asString(data.cityName) || 'Unknown',
    region: asString(data.regionName) || 'Unknown',
    regionCode: asString(data.regionCode),
    country: asString(data.countryName) || 'Unknown',
    countryCode,
    countryFlag: getFlagEmoji(countryCode),
    continent: asString(data.continent) || 'Unknown',
    continentCode: asString(data.continentCode),
    postal: asString(data.zipCode),
    ...asCoordinates(data.latitude, data.longitude),
    timezone: { id: asString(data.timeZone) || (zones.length === 1 ? zones[0] : 'Unknown') },
    callingCode: phoneCode !== undefined && phoneCode !== null && String(phoneCode).trim()
      ? String(phoneCode).trim().replace(/^\+/, '')
      : callingCodeForCountry(countryCode),
    capital: asString(data.capital),
    currency: currencyFromCode(
      (Array.isArray(data.currencies) ? data.currencies[0] : data.currency) ||
        currencyCodeForCountry(countryCode),
    ),
    // Real provider fields only — no invented ISP.
    connection: {
      asn: parseAsnNumber(data.asn) ?? undefined,
      org: asString(data.asnOrganization),
      type: connectionType,
    },
    security: buildSecuritySignals({
      provider: {
        isProxy: typeof data.isProxy === 'boolean' ? data.isProxy : undefined,
        isVpn: typeof data.isVpn === 'boolean' ? data.isVpn : undefined,
        isTor: typeof data.isTor === 'boolean' ? data.isTor : undefined,
        isHosting: typeof data.isHosting === 'boolean' ? data.isHosting : undefined,
      },
      asn: data.asn,
      org: asString(data.asnOrganization),
      connectionType,
    }),
    source: 'freeipapi.com',
    fetchedAt: new Date().toISOString(),
  };
}

async function tryIpifyOwnIp(signal?: AbortSignal): Promise<GeoPartial | null> {
  // ONLY for the visitor's own IP. Using it for a searched target would
  // silently show the visitor's IP as the result. Geo is honestly
  // Unknown — no invented "Global, Worldwide" / 20,0 map pin.
  const res = await fetchWithTimeout('https://api64.ipify.org?format=json', 5000, undefined, signal);
  if (!res.ok) return null;
  const data = await res.json();
  if (!data || typeof data !== 'object' || !isIpAddress(data.ip)) return null;
  const ip = data.ip.trim();
  return {
    ip,
    type: ip.includes(':') ? 'IPv6' : 'IPv4',
    city: 'Unknown',
    region: 'Unknown',
    country: 'Unknown',
    countryCode: '',
    continent: 'Unknown',
    latitude: null,
    longitude: null,
    timezone: { id: 'Unknown' },
    connection: {},
    security: buildSecuritySignals({}),
    source: 'api.ipify.org (IP only — geolocation unavailable)',
    fetchedAt: new Date().toISOString(),
  };
}

/* ---------- Geo race + result cache ----------
   ipwho.is and freeipapi race; first VALID result wins and the loser
   is aborted. `source`/`geoSource` name the winning provider honestly.
   Full results cache 5 minutes (memory + sessionStorage) per query so
   dashboard/compare/bulk revisits are instant; `cached:true` +
   `cacheAgeMs` are exported so the UI can label them. Partial
   (geoKnown:false) results are never cached. */
export const IP_DETAILS_CACHE_TTL_MS = 5 * 60 * 1000;
const IP_CACHE_PREFIX = 'checkhost_ip_v2:'; // v2: v1 could hold partial-DNS results
const ipMemoryCache = new Map<string, { at: number; details: IPDetails }>();

const ipCacheKey = (query?: string): string => {
  if (!query || !query.trim()) return 'self';
  const { clean, isIP, isDomain } = sanitizeInput(query);
  return isIP || isDomain ? clean.toLowerCase() : query.trim().toLowerCase();
};

export function getCachedIPDetails(query?: string): IPDetails | null {
  const key = ipCacheKey(query);
  const now = Date.now();
  const mem = ipMemoryCache.get(key);
  if (mem && now - mem.at < IP_DETAILS_CACHE_TTL_MS) {
    return { ...mem.details, cached: true, cacheAgeMs: now - mem.at };
  }
  try {
    const raw = typeof sessionStorage !== 'undefined'
      ? sessionStorage.getItem(IP_CACHE_PREFIX + key) : null;
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.at !== 'number' || !parsed.details?.ip) return null;
    if (parsed.details.geoKnown === false) return null;
    if (Array.isArray(parsed.details.dnsData?.unknownTypes) &&
        parsed.details.dnsData.unknownTypes.length) return null;
    if (now - parsed.at >= IP_DETAILS_CACHE_TTL_MS) return null;
    ipMemoryCache.set(key, { at: parsed.at, details: parsed.details });
    return { ...parsed.details, cached: true, cacheAgeMs: now - parsed.at };
  } catch {
    return null;
  }
}

export function clearIPDetailsCache(query?: string): void {
  if (query !== undefined) {
    const key = ipCacheKey(query);
    ipMemoryCache.delete(key);
    try { sessionStorage.removeItem(IP_CACHE_PREFIX + key); } catch { /* ignore */ }
    return;
  }
  ipMemoryCache.clear();
}

function storeIPDetailsCache(query: string | undefined, details: IPDetails): void {
  if (details.geoKnown === false) return;
  // Partial DNS (some record types unknown) must not be frozen for 5
  // minutes — a retry should be able to complete the picture.
  if (details.dnsData?.unknownTypes?.length) return;
  const key = ipCacheKey(query);
  const at = Date.now();
  ipMemoryCache.set(key, { at, details });
  try {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.setItem(IP_CACHE_PREFIX + key, JSON.stringify({ at, details }));
    }
  } catch { /* quota/private mode: memory cache still works */ }
}

export const GEO_HEDGE_MS = 800;

/** Hedged geo lookup: ipwho.is first; freeipapi starts only if the
 *  primary has not answered within ~800ms (or fails sooner). A fast
 *  primary answer costs ONE request (data diet); a slow one still gets
 *  the fallback race. First valid result wins, loser is aborted. */
async function raceGeoProviders(
  targetIP: string, signal?: AbortSignal,
): Promise<GeoPartial> {
  if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
  const controllers = [new AbortController(), new AbortController()];
  const linkAbort = () => controllers.forEach((c) => c.abort());
  signal?.addEventListener('abort', linkAbort, { once: true });
  try {
    const geo = await new Promise<GeoPartial | null>((resolve, reject) => {
      let settled = false;
      let started = 0;
      let finished = 0;
      let lookupError: unknown = null;
      let hedgeTimer: ReturnType<typeof setTimeout> | null = null;
      const finishOne = () => {
        finished++;
        if (!settled && started === finished) {
          settled = true;
          if (lookupError) reject(lookupError);
          else resolve(null);
        }
      };
      const startAttempt = (index: number, run: () => Promise<GeoPartial | null>) => {
        started++;
        run().then((result) => {
          if (result && !settled) {
            settled = true;
            if (hedgeTimer) clearTimeout(hedgeTimer);
            controllers.forEach((c, j) => { if (j !== index) c.abort(); });
            resolve(result);
            return;
          }
          // Primary answered empty/failed fast: hedge immediately.
          if (index === 0 && started === 1 && !settled) {
            if (hedgeTimer) clearTimeout(hedgeTimer);
            startAttempt(1, () => tryFreeIpapi(targetIP, controllers[1].signal));
          }
          finishOne();
        }).catch((e) => {
          if (e instanceof LookupError) lookupError = e;
          if (index === 0 && started === 1 && !settled) {
            if (hedgeTimer) clearTimeout(hedgeTimer);
            startAttempt(1, () => tryFreeIpapi(targetIP, controllers[1].signal));
          }
          finishOne();
        });
      };
      startAttempt(0, () => tryIpwho(targetIP, controllers[0].signal));
      hedgeTimer = setTimeout(() => {
        if (!settled && started === 1) {
          startAttempt(1, () => tryFreeIpapi(targetIP, controllers[1].signal));
        }
      }, GEO_HEDGE_MS);
    });
    if (geo) return geo;
  } finally {
    signal?.removeEventListener('abort', linkAbort);
  }
  if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
  if (!targetIP) {
    const own = await tryIpifyOwnIp(signal).catch((e) => {
      if (signal?.aborted) throw e;
      return null;
    });
    if (own) return own;
  }
  throw new LookupError('providers-unreachable',
    'Unable to retrieve IP details — geolocation providers are unreachable right now. Please check your connection and retry.');
}

export function fetchIPDetails(
  query?: string,
  opts?: { signal?: AbortSignal; bypassCache?: boolean } | AbortSignal,
): Promise<IPDetails> {
  const signal = opts instanceof AbortSignal ? opts : opts?.signal;
  const bypassCache = opts instanceof AbortSignal ? false : opts?.bypassCache;
  if (signal?.aborted) return Promise.reject(new DOMException('Aborted', 'AbortError'));
  if (!bypassCache) {
    const cached = getCachedIPDetails(query);
    if (cached) return Promise.resolve(cached);
  }
  // Dashboard + compare + bulk asking the same query share one run;
  // a caller aborting only stops its own wait.
  return withCallerAbort(
    dedupeInFlight(`ip-details:${ipCacheKey(query)}${bypassCache ? ':fresh' : ''}`,
      () => fetchIPDetailsInner(query, bypassCache)),
    signal,
  );
}

async function fetchIPDetailsInner(
  query?: string, bypassCache?: boolean,
): Promise<IPDetails> {
  const signal: AbortSignal | undefined = undefined;
  if (!bypassCache) {
    const cached = getCachedIPDetails(query);
    if (cached) return cached;
  }
  let targetIP = '';
  let queriedDomain: string | undefined = undefined;
  let resolvedIPs: string[] | undefined = undefined;
  let resolvedIpv4: string[] = [];
  let resolvedIpv6: string[] = [];
  let dnsDataPromise: Promise<DomainDNSData> | null = null;
  let httpProbePromise: ReturnType<typeof probeHostHttp> | null = null;
  let nonPublicResolved: string | null = null;

  if (query && query.trim()) {
    const { clean, isIP, isDomain } = sanitizeInput(query);
    if (isDomain) {
      queriedDomain = clean;
      // Resolve first: on NXDOMAIN there is no orphaned DNS/probe work and
      // no unhandled rejection from promises nobody awaits.
      const resolved = await resolveDomainToIP(clean, signal);
      targetIP = resolved.primaryIP;
      resolvedIPs = resolved.allIPs;
      resolvedIpv4 = resolved.ipv4;
      resolvedIpv6 = resolved.ipv6;
      // A domain resolving to a private/reserved address must not leak
      // that address to geo APIs, and must not be HTTP-probed (the probe
      // would connect to a LAN/internal host — SSRF-shaped). DNS data is
      // still shown as an honest partial. Any non-public address in the
      // set also suppresses the probe, since the browser may pick it.
      const allResolved = [...resolved.ipv4, ...resolved.ipv6];
      nonPublicResolved = classifyIpAddress(targetIP) !== 'public' ? targetIP : null;
      const anyNonPublic = allResolved.some((ip) => classifyIpAddress(ip) !== 'public');
      dnsDataPromise = fetchDomainDNSData(clean, signal);
      httpProbePromise = anyNonPublic ? null : probeHostHttp(clean, signal);
      dnsDataPromise.catch(() => {});
      httpProbePromise?.catch(() => {});
    } else if (isIP) {
      targetIP = clean;
      if (classifyIpAddress(clean) !== 'public') {
        throw new LookupError('non-public-ip', nonPublicIpMessage(clean));
      }
    } else {
      const shown = query.trim().length > 80 ? `${query.trim().slice(0, 80)}…` : query.trim();
      throw new LookupError('invalid-input',
        `"${shown}" is not a valid IP address or domain name.`);
    }
  }

  // Geo race, DNS data, HTTP probe and reverse DNS all run in parallel.
  const reversePromise = !queriedDomain && targetIP
    ? resolveReverseDNS(targetIP, signal).catch(() => undefined)
    : Promise.resolve(undefined);
  const geoPromise: Promise<GeoPartial> = nonPublicResolved
    ? Promise.resolve({
        ip: targetIP,
        type: targetIP.includes(':') ? 'IPv6' : 'IPv4',
        city: 'Unknown', region: 'Unknown', country: 'Unknown', countryCode: '',
        continent: 'Unknown', latitude: null, longitude: null,
        timezone: { id: 'Unknown' }, connection: {},
        security: buildSecuritySignals({}),
        source: 'DNS only — resolved address is non-public',
        fetchedAt: new Date().toISOString(),
        geoKnown: false,
        geoError: `${nonPublicIpMessage(targetIP)} The address was not sent to geolocation providers and the host was not probed.`,
      } as GeoPartial)
    : raceGeoProviders(targetIP, signal);

  const settled = await Promise.allSettled([
    geoPromise,
    dnsDataPromise ?? Promise.resolve(null),
    httpProbePromise ?? Promise.resolve(null),
    reversePromise,
  ]);
  if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
  const dnsDataResult = settled[1].status === 'fulfilled' ? settled[1].value : null;
  const httpProbeResult = settled[2].status === 'fulfilled' ? settled[2].value : null;
  const reverseHostname = settled[3].status === 'fulfilled' ? settled[3].value : undefined;
  let geo: GeoPartial;
  if (settled[0].status === 'fulfilled') {
    geo = settled[0].value;
  } else {
    const geoError = settled[0].reason;
    // Geo isolation: a geolocation outage must not discard good DNS/domain
    // data. Return honest partial details (geo Unknown, geoKnown:false).
    // Only for a resolved domain, and only on provider-unreachable —
    // honest diagnoses (reserved/private) still surface as errors.
    const canPartial = Boolean(queriedDomain && targetIP && dnsDataResult) &&
      geoError instanceof LookupError && geoError.code === 'providers-unreachable';
    if (!canPartial) throw geoError;
    geo = {
      ip: targetIP,
      type: targetIP.includes(':') ? 'IPv6' : 'IPv4',
      city: 'Unknown', region: 'Unknown', country: 'Unknown', countryCode: '',
      continent: 'Unknown', latitude: null, longitude: null,
      timezone: { id: 'Unknown' }, connection: {},
      security: buildSecuritySignals({}),
      source: 'DNS only — geolocation providers unreachable',
      fetchedAt: new Date().toISOString(),
      geoKnown: false,
      geoError: 'Geolocation providers are unreachable — location, ISP and security are unknown. DNS/domain data below is real.',
    } as GeoPartial;
  }

  const dnsData = dnsDataResult ?? undefined;
  if (dnsData && httpProbeResult) dnsData.httpStatus = httpProbeResult;

  const resolvedV4 = resolvedIpv4[0] || null;
  const resolvedV6 = resolvedIpv6[0] || null;
  const details: IPDetails = {
    ...geo,
    // Hostname is the queried domain or real PTR only — never the ISP's
    // connection.domain dressed up as a reverse-DNS hostname.
    hostname: queriedDomain || reverseHostname || undefined,
    queriedDomain,
    resolvedIPs,
    dnsData,
    connection: {
      ...geo.connection,
      domain: queriedDomain || geo.connection.domain,
    },
    source: queriedDomain && geo.geoKnown !== false ? `DNS + ${geo.source}` : geo.source,
    geoSource: geo.source,
    cached: false,
    cacheAgeMs: 0,
    // Dual-stack clarity: both families when actually resolved/known.
    ipv4: geo.type === 'IPv4' ? geo.ip : resolvedV4,
    ipv6: geo.type === 'IPv6' ? geo.ip : resolvedV6,
  };
  storeIPDetailsCache(query, details);
  return details;
}

/** Bulk lite: resolve + geo + domain expiry only. No full DNS sweep,
 *  no DKIM selector checks, no HTTP probe — fast enough for bulk rows.
 *  Per-part failures stay honest (geoKnown:false / rdapError). */
export async function fetchBulkLite(
  query: string, signal?: AbortSignal,
): Promise<BulkLiteResult> {
  const { clean, isIP, isDomain } = sanitizeInput(query);
  if (!isIP && !isDomain) {
    return { query, ip: null, geoKnown: false, error: `"${query}" is not a valid IP address or domain name.` };
  }
  if (isIP && classifyIpAddress(clean) !== 'public') {
    return { query, ip: null, geoKnown: false, error: nonPublicIpMessage(clean) };
  }
  let ip: string | null = isIP ? clean : null;
  let resolvedIPs: string[] | undefined;
  if (isDomain) {
    try {
      const resolved = await resolveDomainToIP(clean, signal);
      ip = resolved.primaryIP;
      resolvedIPs = [...resolved.ipv4, ...resolved.ipv6];
    } catch (e: any) {
      if (signal?.aborted) throw e;
      return {
        query, domain: clean, ip: null, geoKnown: false,
        error: e?.message || 'Domain resolution failed.',
      };
    }
  }
  // Same non-public guard as the dashboard: never send a private/
  // reserved resolved address to geo providers.
  const nonPublic = ip && classifyIpAddress(ip) !== 'public' ? ip : null;
  const [geoResult, rdapResult] = await Promise.allSettled([
    nonPublic
      ? Promise.reject(new LookupError('non-public-ip', nonPublicIpMessage(nonPublic)))
      : raceGeoProviders(ip || '', signal),
    isDomain ? fetchRdap(clean, false, signal) : Promise.resolve(null),
  ]);
  if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
  const geo = geoResult.status === 'fulfilled' ? geoResult.value : null;
  const rdap = rdapResult.status === 'fulfilled' ? rdapResult.value : null;
  return {
    query,
    domain: isDomain ? clean : undefined,
    ip: geo?.ip || ip,
    resolvedIPs,
    country: geo?.country,
    countryCode: geo?.countryCode,
    city: geo?.city,
    isp: geo?.connection.isp,
    org: geo?.connection.org,
    asn: geo?.connection.asn,
    asnType: geo?.security?.asnType,
    geoSource: geo?.source,
    geoKnown: Boolean(geo),
    registrar: rdap?.registrar,
    expiresAt: rdap?.expiresAt,
    daysToExpiry: rdap ? rdap.daysToExpiry ?? null : null,
    geoError: geo ? undefined
      : nonPublic ? `${nonPublicIpMessage(nonPublic)} The address was not sent to geolocation providers.`
      : 'Geolocation providers unreachable — location/ISP unknown.',
    rdapError: isDomain && !rdap
      ? (rdapResult.status === 'rejected'
        ? String(rdapResult.reason?.message || 'RDAP lookup failed.')
        : 'RDAP lookup failed.')
      : undefined,
  };
}

/** Bulk lite for many queries, bounded concurrency (default 4). */
export async function fetchBulkLiteMany(
  queries: string[],
  opts: { signal?: AbortSignal; concurrency?: number } = {},
): Promise<BulkLiteResult[]> {
  const concurrency = Math.max(1, Math.min(8, opts.concurrency ?? 4));
  const results: BulkLiteResult[] = new Array(queries.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(concurrency, queries.length) }, async () => {
    while (next < queries.length) {
      const index = next++;
      results[index] = await fetchBulkLite(queries[index], opts.signal);
    }
  });
  await Promise.all(workers);
  return results;
}

/**
 * Perform real latency measurements to Cloudflare and Google
 */
export async function measureLatencies(
  signal?: AbortSignal,
): Promise<LatencyTestResult> {
  // Cloudflare: reuse the trace latency when fresh (<60s) instead of a
  // second fetch; otherwise one trace fetch (single endpoint + fallback
  // inside fetchCloudflareTrace) doubles as the measurement.
  const cloudflare = (async (): Promise<{ ms: number | null; note: string }> => {
    const cachedTrace = getCachedCloudflareTrace();
    if (cachedTrace?.latencyMs !== undefined) {
      return { ms: cachedTrace.latencyMs, note: 'Reused from Cloudflare trace (under 60s old).' };
    }
    try {
      const trace = await fetchCloudflareTrace({ signal });
      if (trace?.latencyMs !== undefined) {
        return { ms: trace.latencyMs, note: 'Measured via Cloudflare trace.' };
      }
    } catch (e: any) {
      if (signal?.aborted) throw e;
    }
    try {
      const t0 = performance.now();
      await fetchWithTimeout('https://cloudflare.com/favicon.ico?_=' + Date.now(), 4000, {
        mode: 'no-cors',
        cache: 'no-store',
      }, signal);
      return { ms: Math.round(performance.now() - t0), note: 'Measured via Cloudflare favicon probe.' };
    } catch (e: any) {
      if (signal?.aborted) throw e;
      return { ms: null, note: 'Cloudflare unreachable — latency unknown.' };
    }
  })();
  const google = (async (): Promise<{ ms: number | null; note: string }> => {
    try {
      const t0 = performance.now();
      await fetchWithTimeout('https://dns.google/resolve?name=example.com&type=A&_=' + Date.now(), 4000, {
        cache: 'no-store',
      }, signal);
      return { ms: Math.round(performance.now() - t0), note: 'Measured via Google DoH (cache-busted).' };
    } catch (e: any) {
      if (signal?.aborted) throw e;
      return { ms: null, note: 'Google DoH unreachable — latency unknown.' };
    }
  })();
  const [cf, goog] = await Promise.all([cloudflare, google]);
  return {
    cloudflareLatency: cf.ms,
    googleLatency: goog.ms,
    status: cf.ms !== null || goog.ms !== null ? 'completed' : 'failed',
    lastChecked: new Date().toLocaleTimeString(),
    cloudflareNote: cf.note,
    googleNote: goog.note,
  };
}

/**
 * Gather client device diagnostics directly from navigator and screen
 */
export function getClientDeviceInfo(): ClientDeviceInfo {
  const nav = typeof navigator !== 'undefined' ? navigator : ({} as any);
  const ua = nav.userAgent || '';

  const { browser, os } = parseUserAgent(ua);

  const screenResolution = typeof window !== 'undefined'
    ? `${window.screen.width} × ${window.screen.height} (${window.devicePixelRatio}x)`
    : 'Unknown';

  const connection = (nav as any).connection || (nav as any).mozConnection || (nav as any).webkitConnection;

  return {
    browser,
    os,
    screenResolution,
    language: nav.language || 'Unknown',
    platform: nav.platform || 'Unknown',
    // No Network Information API = unknown. Never invent 'Broadband / Cellular'.
    connectionType: connection?.effectiveType || connection?.type || undefined,
    downlink: connection?.downlink,
    rtt: connection?.rtt,
    online: nav.onLine !== false,
  };
}

/**
 * Generate Country Flag Emoji from 2-letter ISO code
 */
export function getFlagEmoji(countryCode?: string): string {
  if (!countryCode || !/^[A-Za-z]{2}$/.test(countryCode)) return '🌐';
  const codePoints = countryCode
    .toUpperCase()
    .split('')
    .map(char => 127397 + char.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}
