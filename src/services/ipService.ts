import type { IPDetails, CloudflareTrace, LatencyTestResult, ClientDeviceInfo, DomainDNSData } from '../types.ts';
import { fetchDnsSecurity, fetchWithTimeout, parseCaaRecord, parseSoaRecord, parseSrvRecord } from './proService.ts';
import {
  classifyIpAddress, isNullMx, isValidIpv6, LookupError,
  nonPublicIpMessage, parseUserAgent, sanitizeInput,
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

/**
 * Fetch Cloudflare trace directly from edge
 */
export async function fetchCloudflareTrace(): Promise<CloudflareTrace | null> {
  const endpoints = [
    'https://1.1.1.1/cdn-cgi/trace',
    'https://cloudflare.com/cdn-cgi/trace',
    'https://one.one.one.one/cdn-cgi/trace',
  ];
  // Improvement: race endpoints in parallel instead of 4s+4s+4s sequential.
  const attempts = endpoints.map(async (url): Promise<CloudflareTrace> => {
    const res = await fetchWithTimeout(url, 4000, { cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const trace = parseCloudflareTraceText(await res.text());
    // A garbage 200 (captive portal / proxy page) must not win the race.
    if (!trace.ip || !(trace.colo || trace.fl || trace.h)) throw new Error('garbage trace');
    return trace;
  });
  try {
    return await Promise.any(attempts);
  } catch {
    return null;
  }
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
export async function resolveDomainToIP(domain: string): Promise<{ primaryIP: string; allIPs: string[] }> {
  const providers: { name: string; url: (type: string) => string; headers?: Record<string, string> }[] = [
    { name: 'Google', url: (t) => `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${t}` },
    {
      name: 'Cloudflare',
      url: (t) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${t}`,
      headers: { accept: 'application/dns-json' },
    },
  ];
  let anyResponded = false;
  for (const provider of providers) {
    // A + AAAA in parallel (was sequential; Cloudflare fallback also had
    // no AAAA at all, so IPv6-only domains failed when Google was down).
    const query = async (type: 'A' | 'AAAA'): Promise<{ ips: string[]; nxdomain: boolean; responded: boolean }> => {
      try {
        const res = await fetchWithTimeout(provider.url(type), 4500,
          provider.headers ? { headers: provider.headers } : undefined);
        if (!res.ok) return { ips: [], nxdomain: false, responded: false };
        const data = await res.json();
        if (data?.Status === 3) return { ips: [], nxdomain: true, responded: true };
        if (typeof data?.Status !== 'number' || data.Status !== 0) {
          return { ips: [], nxdomain: false, responded: false };
        }
        const code = type === 'A' ? 1 : 28;
        const ips = (Array.isArray(data.Answer) ? data.Answer : [])
          .filter((ans: any) => ans?.type === code && typeof ans?.data === 'string')
          .map((ans: any) => String(ans.data))
          .filter((ip: string) => type === 'A' ? isIpv4(ip) : isValidIpv6(ip));
        return { ips, nxdomain: false, responded: true };
      } catch {
        return { ips: [], nxdomain: false, responded: false };
      }
    };
    const [a, aaaa] = await Promise.all([query('A'), query('AAAA')]);
    if (a.nxdomain || aaaa.nxdomain) {
      throw new LookupError('nxdomain',
        `Domain "${domain}" does not exist (NXDOMAIN). Please check the spelling.`);
    }
    if (a.responded || aaaa.responded) anyResponded = true;
    const allIPs = a.ips.length ? a.ips : aaaa.ips;
    if (allIPs.length) return { primaryIP: allIPs[0], allIPs };
    // This provider answered but has no address records — still try the
    // other provider before declaring NODATA.
  }
  if (anyResponded) {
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
export async function fetchDomainDNSData(domain: string): Promise<DomainDNSData> {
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
  const results = await Promise.allSettled(
    types.map(async (t) => {
      const res = await fetchWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${t}`, 4000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (data?.Status === 3) return { type: t, answers: [], nxdomain: true };
      if (typeof data?.Status !== 'number' || data.Status !== 0) {
        throw new Error(`DNS status ${data?.Status}`);
      }
      return { type: t, answers: Array.isArray(data.Answer) ? data.Answer : [], nxdomain: false };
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
      if (type === 'TXT') dns.txt = answers.filter((a: any) => a?.type === 16).map((a: any) => String(a?.data || '').replace(/"\s+"/g, '').replace(/^"|"$/g, ''));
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
    );
  } catch {
    // ignore
  }

  return dns;
}

/**
 * Live host HTTP / HTTPS connectivity probe and round-trip ping latency
 */
export async function probeHostHttp(domain: string): Promise<{
  online: boolean;
  state: 'responded' | 'unreachable' | 'unknown';
  latencyMs: number;
  protocol: string;
}> {
  // A no-cors probe only proves "something answered" — the HTTP status is
  // invisible (404/500/captive portal all resolve). `state:'responded'`
  // is the honest verdict; `online` is kept for compatibility and must be
  // labelled "responded", not plain "Online".
  const start = performance.now();
  try {
    await fetchWithTimeout(`https://${domain}/favicon.ico`, 3500, {
      mode: 'no-cors',
      cache: 'no-store',
    });
    return {
      online: true, state: 'responded',
      latencyMs: Math.round(performance.now() - start), protocol: 'HTTPS',
    };
  } catch {
    // An http:// fallback from an https page is blocked as mixed content, so
    // only try it when this page itself is served over http.
    if (typeof window !== 'undefined' && window.location.protocol === 'http:') {
      const start2 = performance.now();
      try {
        await fetchWithTimeout(`http://${domain}/`, 3000, { mode: 'no-cors', cache: 'no-store' });
        return {
          online: true, state: 'responded',
          latencyMs: Math.round(performance.now() - start2), protocol: 'HTTP',
        };
      } catch { /* fall through */ }
    }
    // No answer could mean down, bad TLS, or blocked — unknown, and the
    // latency is not a measured 0ms.
    return { online: false, state: 'unknown', latencyMs: 0, protocol: 'Unreachable' };
  }
}

/**
 * Reverse DNS (PTR) lookup for an IP address
 */
export async function resolveReverseDNS(ip: string): Promise<string | null | undefined> {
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
  try {
    const res = await fetchWithTimeout(
      `https://dns.google/resolve?name=${encodeURIComponent(ptrQuery)}&type=PTR`,
      4000,
    );
    if (!res.ok) return undefined;
    const data = await res.json();
    if (Array.isArray(data.Answer) && data.Answer.length > 0) {
      return String(data.Answer[0].data || '').replace(/\.$/, '') || null;
    }
    return null; // lookup worked, no PTR record
  } catch {
    return undefined; // unknown — do not penalise the email score
  }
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

async function tryIpwho(targetIP: string): Promise<GeoPartial | null> {
  const url = targetIP ? `https://ipwho.is/${encodeURIComponent(targetIP)}` : 'https://ipwho.is/';
  const res = await fetchWithTimeout(url, 6000);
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
  if (targetIP && ip.toLowerCase() !== targetIP.toLowerCase()) return null;
  const currencyCode = asString(data.currency?.code);
  return {
    ip,
    type: ip.includes(':') ? 'IPv6' : 'IPv4',
    city: asString(data.city) || 'Unknown',
    region: asString(data.region) || 'Unknown',
    regionCode: asString(data.region_code),
    country: asString(data.country) || 'Unknown',
    countryCode: asString(data.country_code) || '',
    countryFlag: asString(data.flag?.emoji) || getFlagEmoji(asString(data.country_code)),
    countryFlagSvg: asString(data.flag?.img),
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
    callingCode: asString(data.calling_code),
    capital: asString(data.capital),
    currency: currencyCode ? {
      code: currencyCode,
      name: asString(data.currency?.name) || currencyFromCode(currencyCode)?.name || '',
      symbol: asString(data.currency?.symbol) || currencyFromCode(currencyCode)?.symbol || '',
    } : undefined,
    connection: {
      asn: typeof data.connection?.asn === 'number' || typeof data.connection?.asn === 'string' ? data.connection.asn : undefined,
      org: asString(data.connection?.org),
      isp: asString(data.connection?.isp),
      domain: asString(data.connection?.domain),
    },
    security: {
      isProxy: typeof data.security?.proxy === 'boolean' ? data.security.proxy : undefined,
      isVpn: typeof data.security?.vpn === 'boolean' ? data.security.vpn : undefined,
      isTor: typeof data.security?.tor === 'boolean' ? data.security.tor : undefined,
      isHosting: typeof data.security?.hosting === 'boolean' ? data.security.hosting : undefined,
    },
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

async function tryFreeIpapi(targetIP: string): Promise<GeoPartial | null> {
  // Free tier lives on the free. subdomain with the /api/v1/ path; the apex
  // domain only redirects there.
  const url = targetIP
    ? `https://free.freeipapi.com/api/v1/json/${encodeURIComponent(targetIP)}`
    : 'https://free.freeipapi.com/api/v1/json';
  const res = await fetchWithTimeout(url, 6000);
  if (!res.ok) return null;
  const data = await res.json();
  if (!data || typeof data !== 'object' || !isIpAddress(data.ipAddress)) return null;
  const ip = data.ipAddress.trim();
  // Never present the visitor's own IP as the searched target.
  if (targetIP && ip.toLowerCase() !== targetIP.toLowerCase()) return null;
  // Country-level lists: currencies[0] is the primary currency (USD before
  // the USN/USS fund codes), phoneCodes[0] the calling code. timeZones lists
  // EVERY zone in the country, so only a single-zone country (e.g. BD ->
  // Asia/Dhaka) may claim it; for the US it would be a wrong guess, and
  // Unknown beats wrong. Legacy singular fields are still honoured.
  const zones = Array.isArray(data.timeZones)
    ? data.timeZones.map(asString).filter(Boolean) as string[]
    : [];
  const phoneCode = Array.isArray(data.phoneCodes) ? data.phoneCodes[0] : undefined;
  return {
    ip,
    type: ip.includes(':') ? 'IPv6' : 'IPv4',
    city: asString(data.cityName) || 'Unknown',
    region: asString(data.regionName) || 'Unknown',
    regionCode: asString(data.regionCode),
    country: asString(data.countryName) || 'Unknown',
    countryCode: asString(data.countryCode) || '',
    countryFlag: getFlagEmoji(asString(data.countryCode)),
    continent: asString(data.continent) || 'Unknown',
    continentCode: asString(data.continentCode),
    postal: asString(data.zipCode),
    ...asCoordinates(data.latitude, data.longitude),
    timezone: { id: asString(data.timeZone) || (zones.length === 1 ? zones[0] : 'Unknown') },
    callingCode: phoneCode !== undefined && phoneCode !== null && String(phoneCode).trim()
      ? String(phoneCode).trim().replace(/^\+/, '')
      : undefined,
    capital: asString(data.capital),
    currency: currencyFromCode(
      Array.isArray(data.currencies) ? data.currencies[0] : data.currency,
    ),
    // Real provider fields only — no invented ISP.
    connection: {
      asn: typeof data.asn === 'number' || asString(data.asn) ? data.asn : undefined,
      org: asString(data.asnOrganization),
    },
    security: {
      isProxy: typeof data.isProxy === 'boolean' ? data.isProxy : undefined,
    },
    source: 'freeipapi.com',
    fetchedAt: new Date().toISOString(),
  };
}

async function tryIpifyOwnIp(): Promise<GeoPartial | null> {
  // ONLY for the visitor's own IP. Using it for a searched target would
  // silently show the visitor's IP as the result. Geo is honestly
  // Unknown — no invented "Global, Worldwide" / 20,0 map pin.
  const res = await fetchWithTimeout('https://api64.ipify.org?format=json', 5000);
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
    source: 'api.ipify.org (IP only — geolocation unavailable)',
    fetchedAt: new Date().toISOString(),
  };
}

export async function fetchIPDetails(query?: string): Promise<IPDetails> {
  let targetIP = '';
  let queriedDomain: string | undefined = undefined;
  let resolvedIPs: string[] | undefined = undefined;
  let dnsDataPromise: Promise<DomainDNSData> | null = null;
  let httpProbePromise: ReturnType<typeof probeHostHttp> | null = null;

  if (query && query.trim()) {
    const { clean, isIP, isDomain } = sanitizeInput(query);
    if (isDomain) {
      queriedDomain = clean;
      // Resolve first: on NXDOMAIN there is no orphaned DNS/probe work and
      // no unhandled rejection from promises nobody awaits.
      const resolved = await resolveDomainToIP(clean);
      targetIP = resolved.primaryIP;
      resolvedIPs = resolved.allIPs;
      dnsDataPromise = fetchDomainDNSData(clean);
      httpProbePromise = probeHostHttp(clean);
      dnsDataPromise.catch(() => {});
      httpProbePromise.catch(() => {});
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

  // Improvement: geo providers, DNS data, HTTP probe and reverse DNS all
  // run in parallel (was DNS awaited fully before geo even started).
  const reversePromise = !queriedDomain && targetIP
    ? resolveReverseDNS(targetIP).catch(() => undefined)
    : Promise.resolve(undefined);
  const geoPromise = (async (): Promise<GeoPartial> => {
    for (const attempt of [
      () => tryIpwho(targetIP),
      () => tryFreeIpapi(targetIP),
      ...(!targetIP ? [() => tryIpifyOwnIp()] : []),
    ]) {
      try {
        const geo = await attempt();
        if (geo) return geo;
      } catch (e) {
        if (e instanceof LookupError) throw e; // honest diagnosis, no fallthrough
        // transient provider failure: try the next provider
      }
    }
    throw new LookupError('providers-unreachable',
      'Unable to retrieve IP details — geolocation providers are unreachable right now. Please check your connection and retry.');
  })();

  const settled = await Promise.allSettled([
    geoPromise,
    dnsDataPromise ?? Promise.resolve(null),
    httpProbePromise ?? Promise.resolve(null),
    reversePromise,
  ]);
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
      timezone: { id: 'Unknown' }, connection: {}, security: {},
      source: 'DNS only — geolocation providers unreachable',
      fetchedAt: new Date().toISOString(),
      geoKnown: false,
      geoError: 'Geolocation providers are unreachable — location, ISP and security are unknown. DNS/domain data below is real.',
    } as GeoPartial;
  }

  const dnsData = dnsDataResult ?? undefined;
  if (dnsData && httpProbeResult) dnsData.httpStatus = httpProbeResult;

  return {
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
    source: queriedDomain ? `DNS + ${geo.source}` : geo.source,
  };
}

/**
 * Perform real latency measurements to Cloudflare and Google
 */
export async function measureLatencies(): Promise<LatencyTestResult> {
  // Improvement: Cloudflare + Google measured in parallel.
  const cloudflare = (async (): Promise<number | null> => {
    try {
      const t0 = performance.now();
      await fetchWithTimeout('https://1.1.1.1/cdn-cgi/trace?_=' + Date.now(), 4000, {
        cache: 'no-store',
        mode: 'cors',
      });
      return Math.round(performance.now() - t0);
    } catch {
      try {
        const t0 = performance.now();
        await fetchWithTimeout('https://cloudflare.com/favicon.ico?_=' + Date.now(), 4000, {
          mode: 'no-cors',
          cache: 'no-store',
        });
        return Math.round(performance.now() - t0);
      } catch {
        return null;
      }
    }
  })();
  const google = (async (): Promise<number | null> => {
    try {
      const t0 = performance.now();
      await fetchWithTimeout('https://dns.google/resolve?name=example.com&type=A&_=' + Date.now(), 4000, {
        cache: 'no-store',
      });
      return Math.round(performance.now() - t0);
    } catch {
      return null;
    }
  })();
  const [cloudflareLatency, googleLatency] = await Promise.all([cloudflare, google]);
  return {
    cloudflareLatency,
    googleLatency,
    status: cloudflareLatency !== null || googleLatency !== null ? 'completed' : 'failed',
    lastChecked: new Date().toLocaleTimeString(),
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
