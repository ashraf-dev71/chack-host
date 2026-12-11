import { IPDetails, CloudflareTrace, LatencyTestResult, ClientDeviceInfo, DomainDNSData } from '../types';
import { fetchDnsSecurity, fetchWithTimeout, parseCaaRecord, parseSoaRecord, parseSrvRecord } from './proService';
import { isValidIpv6, parseUserAgent, sanitizeInput } from './proLogic';

export { sanitizeInput, isValidIpv6 } from './proLogic';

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
const asNumberInRange = (value: unknown, min: number, max: number): number => {
  const n = Number(value);
  return Number.isFinite(n) && n >= min && n <= max ? n : 0;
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

  for (const url of endpoints) {
    try {
      const res = await fetchWithTimeout(url, 4000, { cache: 'no-store' });
      if (res.ok) {
        const text = await res.text();
        const trace = parseCloudflareTraceText(text);
        // A garbage 200 (captive portal / proxy page) must not stop fallback.
        if (trace.ip && (trace.colo || trace.fl || trace.h)) return trace;
      }
    } catch {
      // try next endpoint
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
  // Provider 1: Google DNS over HTTPS
  try {
    const res = await fetchWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`, 4500);

    if (res.ok) {
      const data = await res.json();
      if (data.Status === 3) {
        throw new Error(`Domain "${domain}" does not exist (NXDOMAIN). Please check the spelling.`);
      }

      if (data.Answer && Array.isArray(data.Answer)) {
        // type 1 = A record (IPv4)
        const aRecords = data.Answer.filter((ans: any) => ans?.type === 1 && isIpv4(String(ans?.data || ''))).map((ans: any) => String(ans.data));
        if (aRecords.length > 0) {
          return { primaryIP: aRecords[0], allIPs: aRecords };
        }
      }

      // If no A record, check for AAAA (IPv6)
      const resV6 = await fetchWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=AAAA`, 4500);
      if (resV6.ok) {
        const dataV6 = await resV6.json();
        if (dataV6.Answer && Array.isArray(dataV6.Answer)) {
          const aaaaRecords = dataV6.Answer.filter((ans: any) => ans?.type === 28 && isValidIpv6(String(ans?.data || '').toLowerCase())).map((ans: any) => String(ans.data));
          if (aaaaRecords.length > 0) {
            return { primaryIP: aaaaRecords[0], allIPs: aaaaRecords };
          }
        }
      }
    }
  } catch (err: any) {
    if (err.message && err.message.includes('NXDOMAIN')) {
      throw err;
    }
  }

  // Provider 2: Cloudflare DNS over HTTPS
  try {
    const res = await fetchWithTimeout(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A`, 4500, {
      headers: { accept: 'application/dns-json' },
    });

    if (res.ok) {
      const data = await res.json();
      if (data.Status === 3) {
        throw new Error(`Domain "${domain}" does not exist. Please verify the domain name.`);
      }

      if (data.Answer && Array.isArray(data.Answer)) {
        const aRecords = data.Answer.filter((ans: any) => ans?.type === 1 && isIpv4(String(ans?.data || ''))).map((ans: any) => String(ans.data));
        if (aRecords.length > 0) {
          return { primaryIP: aRecords[0], allIPs: aRecords };
        }
      }
    }
  } catch (err: any) {
    if (err.message && err.message.includes('does not exist')) {
      throw err;
    }
  }

  throw new Error(`Unable to resolve domain "${domain}". Please verify the domain name and try again.`);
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

  const results = await Promise.allSettled(
    types.map(async (t) => {
      const res = await fetchWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${t}`, 4000);
      if (!res.ok) return { type: t, answers: [] };
      const data = await res.json();
      return { type: t, answers: Array.isArray(data.Answer) ? data.Answer : [] };
    })
  );

  results.forEach((r) => {
    if (r.status === 'fulfilled') {
      const { type, answers } = r.value;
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

  // Email / issuance security summary (SPF, DMARC, DKIM common selectors, CAA).
  // Never block the DNS card on it: failures leave `security` undefined.
  try {
    dns.security = await fetchDnsSecurity(domain, dns.txt, (dns.caa || []).map((c) => c.raw));
  } catch {
    // ignore
  }

  return dns;
}

/**
 * Live host HTTP / HTTPS connectivity probe and round-trip ping latency
 */
export async function probeHostHttp(domain: string): Promise<{ online: boolean; latencyMs: number; protocol: string }> {
  const start = performance.now();
  try {
    await fetchWithTimeout(`https://${domain}/favicon.ico`, 3500, {
      mode: 'no-cors',
      cache: 'no-store',
    });
    return { online: true, latencyMs: Math.max(2, Math.round(performance.now() - start)), protocol: 'HTTPS' };
  } catch {
    // An http:// fallback from an https page is blocked as mixed content, so
    // only try it when this page itself is served over http.
    if (typeof window !== 'undefined' && window.location.protocol === 'http:') {
      const start2 = performance.now();
      try {
        await fetchWithTimeout(`http://${domain}/`, 3000, { mode: 'no-cors', cache: 'no-store' });
        return { online: true, latencyMs: Math.max(2, Math.round(performance.now() - start2)), protocol: 'HTTP' };
      } catch { /* fall through */ }
    }
    return { online: false, latencyMs: 0, protocol: 'Unreachable' };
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
export async function fetchIPDetails(query?: string): Promise<IPDetails> {
  let targetIP = '';
  let queriedDomain: string | undefined = undefined;
  let resolvedIPs: string[] | undefined = undefined;
  let dnsDataPromise: Promise<DomainDNSData> | null = null;
  let httpProbePromise: Promise<{ online: boolean; latencyMs: number; protocol: string }> | null = null;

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
    } else {
      throw new Error(`"${query.trim()}" is not a valid IP address or domain name.`);
    }
  }

  // Await DNS data if domain
  const [dnsDataResult, httpProbeResult] = await Promise.allSettled([
    dnsDataPromise ?? Promise.resolve(null),
    httpProbePromise ?? Promise.resolve(null),
  ]);

  const dnsData = dnsDataResult.status === 'fulfilled' && dnsDataResult.value ? dnsDataResult.value : undefined;
  if (dnsData && httpProbeResult.status === 'fulfilled' && httpProbeResult.value) {
    dnsData.httpStatus = httpProbeResult.value;
  }

  // If IP lookup (not domain), perform reverse DNS check
  let reverseHostname: string | undefined = undefined;
  if (!queriedDomain && targetIP) {
    reverseHostname = (await resolveReverseDNS(targetIP)) || undefined;
  }

  // Try ipwho.is first. Any failure (timeout/abort/network/malformed or an
  // explicit provider error) falls through to the next provider; browser
  // abort/network messages differ too much to pattern-match safely.
  try {
    const url = targetIP ? `https://ipwho.is/${encodeURIComponent(targetIP)}` : 'https://ipwho.is/';
    const res = await fetchWithTimeout(url, 6000);
    if (res.ok) {
      const data = await res.json();
      if (data && typeof data === 'object' && data.success !== false && isIpAddress(data.ip)) {
        const ip = data.ip.trim();
        if (!targetIP || ip.toLowerCase() === targetIP.toLowerCase()) {
          return {
            ip,
            type: ip.includes(':') ? 'IPv6' : 'IPv4',
            hostname: queriedDomain || reverseHostname || asString(data.connection?.domain),
            queriedDomain,
            resolvedIPs,
            dnsData,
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
            latitude: asNumberInRange(data.latitude, -90, 90),
            longitude: asNumberInRange(data.longitude, -180, 180),
            timezone: {
              id: asString(data.timezone?.id) || 'UTC',
              abbr: asString(data.timezone?.abbr),
              offset: typeof data.timezone?.offset === 'number' || typeof data.timezone?.offset === 'string' ? data.timezone.offset : undefined,
              utc: asString(data.timezone?.utc),
              currentTime: asString(data.timezone?.current_time),
            },
            callingCode: asString(data.calling_code),
            capital: asString(data.capital),
            currency: data.currency && typeof data.currency === 'object' ? {
              code: asString(data.currency.code) || '',
              name: asString(data.currency.name) || '',
              symbol: asString(data.currency.symbol) || '',
            } : undefined,
            connection: {
              asn: typeof data.connection?.asn === 'number' || typeof data.connection?.asn === 'string' ? data.connection.asn : undefined,
              org: asString(data.connection?.org),
              isp: asString(data.connection?.isp),
              domain: queriedDomain || asString(data.connection?.domain),
            },
            security: {
              isProxy: typeof data.security?.proxy === 'boolean' ? data.security.proxy : undefined,
              isVpn: typeof data.security?.vpn === 'boolean' ? data.security.vpn : undefined,
              isTor: typeof data.security?.tor === 'boolean' ? data.security.tor : undefined,
              isHosting: typeof data.security?.hosting === 'boolean' ? data.security.hosting : undefined,
            },
            source: queriedDomain ? `DNS + ipwho.is` : 'ipwho.is',
            fetchedAt: new Date().toISOString(),
          };
        }
      }
    }
  } catch {
    // fall through to freeipapi
  }

  // Fallback 1: freeipapi.com
  try {
    const url = targetIP
      ? `https://freeipapi.com/api/json/${encodeURIComponent(targetIP)}`
      : 'https://freeipapi.com/api/json';
    const res = await fetchWithTimeout(url, 6000);

    if (res.ok) {
      const data = await res.json();
      if (!data || typeof data !== 'object' || !isIpAddress(data.ipAddress)) {
        throw new Error('malformed fallback response');
      }
      const ip = data.ipAddress.trim();
      // Never present the visitor's own IP as the searched target.
      if (targetIP && ip.toLowerCase() !== targetIP.toLowerCase()) {
        throw new Error('fallback returned a different IP');
      }
      return {
        ip,
        type: ip.includes(':') ? 'IPv6' : 'IPv4',
        hostname: queriedDomain || reverseHostname,
        queriedDomain,
        resolvedIPs,
        dnsData,
        city: asString(data.cityName) || 'Unknown',
        region: asString(data.regionName) || 'Unknown',
        country: asString(data.countryName) || 'Unknown',
        countryCode: asString(data.countryCode) || '',
        countryFlag: getFlagEmoji(asString(data.countryCode)),
        continent: asString(data.continent) || 'Unknown',
        postal: asString(data.zipCode),
        latitude: asNumberInRange(data.latitude, -90, 90),
        longitude: asNumberInRange(data.longitude, -180, 180),
        timezone: {
          id: asString(data.timeZone) || 'UTC',
        },
        connection: {
          isp: 'Standard ISP',
          domain: queriedDomain,
        },
        source: queriedDomain ? `DNS + freeipapi` : 'freeipapi.com',
        fetchedAt: new Date().toISOString(),
      };
    }
  } catch {
    // Continue to fallback 2
  }

  // Fallback 2: api.ipify.org — ONLY for the visitor's own IP. Using it for a
  // searched target would silently show the visitor's IP as the result.
  if (!targetIP) try {
    const res = await fetchWithTimeout('https://api64.ipify.org?format=json', 5000);
    if (res.ok) {
      const data = await res.json();
      if (!data || typeof data !== 'object' || !isIpAddress(data.ip)) throw new Error('malformed ipify response');
      return {
        ip: data.ip.trim(),
        type: data.ip.includes(':') ? 'IPv6' : 'IPv4',
        hostname: queriedDomain || reverseHostname,
        queriedDomain,
        resolvedIPs,
        dnsData,
        city: 'Global',
        region: 'Internet',
        country: 'Worldwide',
        countryCode: '',
        countryFlag: '🌐',
        continent: 'Global',
        latitude: 20,
        longitude: 0,
        timezone: {
          id: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
        },
        connection: {
          isp: 'Detected via IPify',
          domain: queriedDomain,
        },
        source: 'api.ipify.org',
        fetchedAt: new Date().toISOString(),
      };
    }
  } catch {
    // fallback exhausted
  }

  throw new Error('Unable to retrieve IP details. Please check your network connection.');
}

/**
 * Perform real latency measurements to Cloudflare and Google
 */
export async function measureLatencies(): Promise<LatencyTestResult> {
  const result: LatencyTestResult = {
    cloudflareLatency: null,
    googleLatency: null,
    status: 'testing',
    lastChecked: new Date().toLocaleTimeString(),
  };

  // Test Cloudflare edge (1.1.1.1)
  try {
    const t0 = performance.now();
    await fetchWithTimeout('https://1.1.1.1/cdn-cgi/trace?_=' + Date.now(), 4000, {
      cache: 'no-store',
      mode: 'cors',
    });
    const t1 = performance.now();
    result.cloudflareLatency = Math.round(t1 - t0);
  } catch {
    // try fallback image beacon
    try {
      const t0 = performance.now();
      await fetchWithTimeout('https://cloudflare.com/favicon.ico?_=' + Date.now(), 4000, {
        mode: 'no-cors',
        cache: 'no-store',
      });
      const t1 = performance.now();
      result.cloudflareLatency = Math.round(t1 - t0);
    } catch {
      result.cloudflareLatency = null;
    }
  }

  // Test Google DNS (dns.google)
  try {
    const t0 = performance.now();
    await fetchWithTimeout('https://dns.google/resolve?name=example.com&type=A&_=' + Date.now(), 4000, {
      cache: 'no-store',
    });
    const t1 = performance.now();
    result.googleLatency = Math.round(t1 - t0);
  } catch {
    result.googleLatency = null;
  }

  result.status = (result.cloudflareLatency !== null || result.googleLatency !== null) ? 'completed' : 'failed';
  return result;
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
    language: nav.language || 'en-US',
    platform: nav.platform || 'Unknown',
    connectionType: connection?.effectiveType || connection?.type || 'Broadband / Cellular',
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
