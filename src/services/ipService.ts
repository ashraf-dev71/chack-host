import { IPDetails, CloudflareTrace, LatencyTestResult, ClientDeviceInfo, DomainDNSData } from '../types';
import { fetchDnsSecurity, fetchWithTimeout, parseCaaRecord, parseSoaRecord, parseSrvRecord } from './proService';
import { sanitizeInput } from './proLogic';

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
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 4000);

      const res = await fetch(url, {
        signal: controller.signal,
        cache: 'no-store',
      });
      clearTimeout(timeout);

      if (res.ok) {
        const text = await res.text();
        return parseCloudflareTraceText(text);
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
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4500);

    const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`, {
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (res.ok) {
      const data = await res.json();
      if (data.Status === 3) {
        throw new Error(`Domain "${domain}" does not exist (NXDOMAIN). Please check the spelling.`);
      }

      if (data.Answer && Array.isArray(data.Answer)) {
        // type 1 = A record (IPv4)
        const aRecords = data.Answer.filter((ans: any) => ans.type === 1).map((ans: any) => ans.data);
        if (aRecords.length > 0) {
          return { primaryIP: aRecords[0], allIPs: aRecords };
        }
      }

      // If no A record, check for AAAA (IPv6)
      const resV6 = await fetchWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=AAAA`, 4500);
      if (resV6.ok) {
        const dataV6 = await resV6.json();
        if (dataV6.Answer && Array.isArray(dataV6.Answer)) {
          const aaaaRecords = dataV6.Answer.filter((ans: any) => ans.type === 28).map((ans: any) => ans.data);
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
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4500);

    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A`, {
      headers: { accept: 'application/dns-json' },
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (res.ok) {
      const data = await res.json();
      if (data.Status === 3) {
        throw new Error(`Domain "${domain}" does not exist. Please verify the domain name.`);
      }

      if (data.Answer && Array.isArray(data.Answer)) {
        const aRecords = data.Answer.filter((ans: any) => ans.type === 1).map((ans: any) => ans.data);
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
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${t}`, {
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!res.ok) return { type: t, answers: [] };
      const data = await res.json();
      return { type: t, answers: Array.isArray(data.Answer) ? data.Answer : [] };
    })
  );

  results.forEach((r) => {
    if (r.status === 'fulfilled') {
      const { type, answers } = r.value;
      if (type === 'A') dns.a = answers.filter((a: any) => a.type === 1).map((a: any) => a.data);
      if (type === 'AAAA') dns.aaaa = answers.filter((a: any) => a.type === 28).map((a: any) => a.data);
      if (type === 'MX') {
        dns.mx = answers
          .filter((a: any) => a.type === 15)
          .map((a: any) => {
            const parts = (a.data || '').trim().split(/\s+/);
            if (parts.length > 1 && !isNaN(Number(parts[0]))) {
              return { priority: Number(parts[0]), host: parts.slice(1).join(' ') };
            }
            return { host: a.data };
          });
      }
      if (type === 'NS') dns.ns = answers.filter((a: any) => a.type === 2).map((a: any) => a.data);
      if (type === 'TXT') dns.txt = answers.filter((a: any) => a.type === 16).map((a: any) => String(a.data || '').replace(/"\s+"/g, '').replace(/^"|"$/g, ''));
      if (type === 'CNAME') dns.cname = answers.filter((a: any) => a.type === 5).map((a: any) => a.data);
      if (type === 'SOA') dns.soa = answers.filter((a: any) => a.type === 6).map((a: any) => parseSoaRecord(a.data));
      if (type === 'SRV') dns.srv = answers.filter((a: any) => a.type === 33).map((a: any) => parseSrvRecord(a.data));
      if (type === 'CAA') dns.caa = answers.filter((a: any) => a.type === 257).map((a: any) => parseCaaRecord(a.data));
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
      // Start fetching full DNS records & HTTP probe in background while resolving IP
      dnsDataPromise = fetchDomainDNSData(clean);
      httpProbePromise = probeHostHttp(clean);

      // Resolve domain to IP
      const resolved = await resolveDomainToIP(clean);
      targetIP = resolved.primaryIP;
      resolvedIPs = resolved.allIPs;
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

  // Try ipwho.is first
  try {
    const url = targetIP ? `https://ipwho.is/${encodeURIComponent(targetIP)}` : 'https://ipwho.is/';
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);

    const res = await fetch(url, { signal: controller.signal });
    clearTimeout(timeout);

    if (res.ok) {
      const data = await res.json();
      if (data.success !== false && typeof data.ip === 'string' && data.ip) {
        return {
          ip: data.ip,
          type: data.type || (data.ip.includes(':') ? 'IPv6' : 'IPv4'),
          hostname: queriedDomain || reverseHostname || data.connection?.domain,
          queriedDomain,
          resolvedIPs,
          dnsData,
          city: data.city || 'Unknown',
          region: data.region || 'Unknown',
          regionCode: data.region_code,
          country: data.country || 'Unknown',
          countryCode: data.country_code || '',
          countryFlag: data.flag?.emoji || getFlagEmoji(data.country_code),
          countryFlagSvg: data.flag?.img,
          continent: data.continent || 'Unknown',
          continentCode: data.continent_code,
          postal: data.postal,
          latitude: Number(data.latitude) || 0,
          longitude: Number(data.longitude) || 0,
          timezone: {
            id: data.timezone?.id || 'UTC',
            abbr: data.timezone?.abbr,
            offset: data.timezone?.offset,
            utc: data.timezone?.utc,
            currentTime: data.timezone?.current_time,
          },
          callingCode: data.calling_code,
          capital: data.capital,
          currency: data.currency ? {
            code: data.currency.code || '',
            name: data.currency.name || '',
            symbol: data.currency.symbol || '',
          } : undefined,
          connection: {
            asn: data.connection?.asn,
            org: data.connection?.org,
            isp: data.connection?.isp,
            domain: queriedDomain || data.connection?.domain,
          },
          security: {
            isProxy: data.security?.proxy,
            isVpn: data.security?.vpn,
            isTor: data.security?.tor,
            isHosting: data.security?.hosting,
          },
          source: queriedDomain ? `DNS + ipwho.is` : 'ipwho.is',
          fetchedAt: new Date().toISOString(),
        };
      } else if (data.message && targetIP) {
        throw new Error(data.message);
      }
    }
  } catch (err: any) {
    if (err?.message && !err.message.includes('fetch') && !err.message.includes('Abort')) {
      throw err;
    }
  }

  // Fallback 1: freeipapi.com
  try {
    const url = targetIP
      ? `https://freeipapi.com/api/json/${encodeURIComponent(targetIP)}`
      : 'https://freeipapi.com/api/json';
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);

    const res = await fetch(url, { signal: controller.signal });
    clearTimeout(timeout);

    if (res.ok) {
      const data = await res.json();
      // Never present the visitor's own IP as the searched target.
      if (targetIP && data.ipAddress && data.ipAddress.toLowerCase() !== targetIP.toLowerCase()) {
        throw new Error('fallback returned a different IP');
      }
      if (!data.ipAddress && !targetIP) throw new Error('no IP in fallback response');
      return {
        ip: data.ipAddress || targetIP,
        type: data.ipVersion === 6 ? 'IPv6' : 'IPv4',
        hostname: queriedDomain || reverseHostname,
        queriedDomain,
        resolvedIPs,
        dnsData,
        city: data.cityName || 'Unknown',
        region: data.regionName || 'Unknown',
        country: data.countryName || 'Unknown',
        countryCode: data.countryCode || '',
        countryFlag: getFlagEmoji(data.countryCode),
        continent: data.continent || 'Unknown',
        postal: data.zipCode,
        latitude: Number(data.latitude) || 0,
        longitude: Number(data.longitude) || 0,
        timezone: {
          id: data.timeZone || 'UTC',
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
      return {
        ip: data.ip,
        type: String(data.ip).includes(':') ? 'IPv6' : 'IPv4',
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

  // Browser detection
  let browser = 'Unknown Browser';
  if (ua.includes('Firefox/')) {
    browser = 'Mozilla Firefox ' + (ua.split('Firefox/')[1]?.split(' ')[0] || '');
  } else if (ua.includes('Edg/')) {
    browser = 'Microsoft Edge ' + (ua.split('Edg/')[1]?.split(' ')[0] || '');
  } else if (ua.includes('Chrome/')) {
    browser = 'Google Chrome ' + (ua.split('Chrome/')[1]?.split(' ')[0] || '');
  } else if (ua.includes('Safari/') && !ua.includes('Chrome')) {
    browser = 'Apple Safari ' + (ua.split('Version/')[1]?.split(' ')[0] || '');
  } else if (ua.includes('Opera/') || ua.includes('OPR/')) {
    browser = 'Opera';
  }

  // OS detection
  let os = 'Unknown OS';
  if (ua.includes('Windows NT 10.0')) os = 'Windows 10/11';
  else if (ua.includes('Windows NT 6.3')) os = 'Windows 8.1';
  else if (ua.includes('Windows NT 6.1')) os = 'Windows 7';
  else if (ua.includes('Mac OS X')) {
    const match = ua.match(/Mac OS X (\d+[._]\d+[._]?\d*)/);
    os = match ? `macOS ${match[1].replace(/_/g, '.')}` : 'macOS';
  } else if (ua.includes('Android')) {
    const match = ua.match(/Android\s([0-9.]*)/);
    os = match ? `Android ${match[1]}` : 'Android';
  } else if (ua.includes('iPhone') || ua.includes('iPad')) {
    os = 'Apple iOS';
  } else if (ua.includes('Linux')) {
    os = 'Linux';
  }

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
