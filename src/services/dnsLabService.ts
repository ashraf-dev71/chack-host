/* DNS Lab fetching — real DoH JSON queries only, no invented data.
   Primary resolver Cloudflare (AD flag + DNSKEY/RRSIG visible), Google
   fallback on network/HTTP failure. Propagation/speed use the same four
   CORS-verified resolvers as the dashboard: Google, Cloudflare, AliDNS,
   DNS.SB. Quad9 has no browser JSON API and is not claimed. */
import { fetchWithTimeout, DKIM_SELECTORS } from './proService.ts';
import { parseDkimRecord, parseDmarc, parseSpf, propagationSummary } from './proLogic.ts';
import {
  DNS_RECORD_TYPES, parseDohResponse, randomLabel, wildcardVerdict,
  danglingCnameRisk, countSpfLookups, findSpfRecord, parseTagRecord,
  reverseDnsName, fcrdnsVerdict, median, rankSpeed, dnssecVerdict,
  wwwConsistency, dnsHealthScore, customResolverUrl,
  type DohResult, type SpeedEntry, type CheckStatus, type DanglingRisk,
} from './dnsLabLogic.ts';

export const LAB_RESOLVERS: { name: string; url: (name: string, type: string) => string }[] = [
  { name: 'Google', url: (n, t) => `https://dns.google/resolve?name=${encodeURIComponent(n)}&type=${t}&do=true` },
  { name: 'Cloudflare', url: (n, t) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(n)}&type=${t}&do=true` },
  { name: 'AliDNS', url: (n, t) => `https://dns.alidns.com/resolve?name=${encodeURIComponent(n)}&type=${t}` },
  { name: 'DNS.SB', url: (n, t) => `https://doh.dns.sb/dns-query?name=${encodeURIComponent(n)}&type=${t}` },
];

/* A timeout inside fetchWithTimeout also surfaces as AbortError — that is
   NOT a user cancel and must fall through to the fallback resolver. Only an
   aborted external signal means the caller cancelled. */
const isAbort = (_e: any, signal?: AbortSignal) => Boolean(signal?.aborted);

async function dohFrom(
  resolver: { name: string; url: (n: string, t: string) => string },
  name: string, type: string, signal?: AbortSignal, timeoutMs = 7000,
): Promise<DohResult> {
  const started = performance.now();
  const res = await fetchWithTimeout(resolver.url(name, type), timeoutMs, {
    headers: { accept: 'application/dns-json' },
  }, signal);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = await res.json();
  const parsed = parseDohResponse(data, name, type, resolver.name);
  parsed.ms = Math.round(performance.now() - started);
  return parsed;
}

/** One DoH query: Cloudflare first, Google fallback. Never throws except abort. */
export async function dohQuery(
  name: string, type: string, signal?: AbortSignal,
): Promise<DohResult> {
  const [google, cloudflare] = LAB_RESOLVERS;
  try {
    const first = await dohFrom(cloudflare, name, type, signal);
    // SERVFAIL/REFUSED can be resolver-specific — one Google retry before
    // reporting an error. NXDOMAIN/NODATA are real answers, never retried.
    if (first.status === 'error' && (first.rcode === 2 || first.rcode === 5)) {
      try {
        const second = await dohFrom(google, name, type, signal);
        if (second.status !== 'error') return second;
      } catch (e: any) {
        if (isAbort(e, signal)) throw e;
      }
    }
    return first;
  } catch (e: any) {
    if (isAbort(e, signal)) throw e;
    try {
      return await dohFrom(google, name, type, signal);
    } catch (e2: any) {
      if (isAbort(e2, signal)) throw e2;
      return {
        name, type, status: 'error', rcode: null, ad: false,
        answers: [], allAnswers: [], rrsigCount: 0, raw: null,
        fetchedAt: Date.now(), resolver: '',
        error: 'Both resolvers failed or timed out — status unknown.',
      };
    }
  }
}

export interface EmailDeep {
  spf: {
    status: CheckStatus; record: string | null; detail: string;
    lookupCount: number | null; overLimit: boolean; countUnknown: boolean;
    chain: { domain: string; mechanisms: number }[]; loops: string[];
  };
  dmarc: { status: CheckStatus; record: string | null; detail: string; tags: Record<string, string> };
  dkim: { foundSelectors: string[]; testedSelectors: string[]; known: boolean };
  bimi: { status: 'present' | 'missing' | 'unknown'; record: string | null; tags: Record<string, string> };
  mtaSts: { status: 'present' | 'missing' | 'unknown'; record: string | null; tags: Record<string, string> };
  tlsRpt: { status: 'present' | 'missing' | 'unknown'; record: string | null; tags: Record<string, string> };
}

async function txtAt(name: string, signal?: AbortSignal): Promise<string[] | null> {
  const r = await dohQuery(name, 'TXT', signal);
  if (r.status === 'error') return null;
  return r.answers.map((a) => a.data);
}

function tagStatus(records: string[] | null, prefix: RegExp): {
  status: 'present' | 'missing' | 'unknown'; record: string | null; tags: Record<string, string>;
} {
  if (records === null) return { status: 'unknown', record: null, tags: {} };
  const record = records.find((t) => prefix.test(t.trim())) || null;
  return record
    ? { status: 'present', record, tags: parseTagRecord(record) }
    : { status: 'missing', record: null, tags: {} };
}

export async function fetchEmailDeep(
  domain: string, rootTxt: string[] | null, signal?: AbortSignal,
): Promise<EmailDeep> {
  const [dmarcTxt, bimiTxt, mtaTxt, tlsTxt, dkimResults] = await Promise.all([
    txtAt(`_dmarc.${domain}`, signal),
    txtAt(`default._bimi.${domain}`, signal),
    txtAt(`_mta-sts.${domain}`, signal),
    txtAt(`_smtp._tls.${domain}`, signal),
    Promise.all(DKIM_SELECTORS.map(async (selector) => {
      const records = await txtAt(`${selector}._domainkey.${domain}`, signal);
      return { selector, known: records !== null, record: records ? parseDkimRecord(records) : null };
    })),
  ]);

  // SPF + recursive lookup count
  let spf: EmailDeep['spf'];
  if (rootTxt === null) {
    spf = {
      status: 'unknown', record: null, detail: 'TXT lookup failed — SPF status unknown.',
      lookupCount: null, overLimit: false, countUnknown: true, chain: [], loops: [],
    };
  } else {
    const parsed = parseSpf(rootTxt);
    const record = findSpfRecord(rootTxt);
    const status: CheckStatus =
      parsed.status === 'pass' ? 'pass' : parsed.status === 'warn' ? 'warn' : 'fail';
    if (!record) {
      spf = {
        status, record: null, detail: parsed.detail,
        lookupCount: null, overLimit: false, countUnknown: false, chain: [], loops: [],
      };
    } else {
      const counted = await countSpfLookups(record, (d) => txtAt(d, signal));
      spf = {
        status: counted.overLimit ? 'warn' : status,
        record,
        detail: counted.overLimit
          ? `${parsed.detail} But it needs ${counted.count} DNS lookups — over the RFC 7208 limit of 10, receivers may return permerror.`
          : parsed.detail,
        lookupCount: counted.count, overLimit: counted.overLimit,
        countUnknown: counted.unknown, chain: counted.chain, loops: counted.loops,
      };
    }
  }

  const dmarcParsed = dmarcTxt === null ? null : parseDmarc(dmarcTxt);
  const dmarcRecord = dmarcTxt?.find((t) => /^v=DMARC1(\s|;|$)/i.test(t.trim())) || null;

  return {
    spf,
    dmarc: {
      status: dmarcParsed === null ? 'unknown'
        : dmarcParsed.status === 'pass' ? 'pass'
        : dmarcParsed.status === 'warn' ? 'warn' : 'fail',
      record: dmarcRecord,
      detail: dmarcParsed ? dmarcParsed.detail : 'DMARC lookup failed — status unknown.',
      tags: dmarcRecord ? parseTagRecord(dmarcRecord) : {},
    },
    dkim: {
      foundSelectors: dkimResults.filter((r) => r.record).map((r) => r.selector),
      testedSelectors: DKIM_SELECTORS,
      known: dkimResults.some((r) => r.known),
    },
    bimi: tagStatus(bimiTxt, /^v=BIMI1(\s|;|$)/i),
    mtaSts: tagStatus(mtaTxt, /^v=STSv1(\s|;|$)/i),
    tlsRpt: tagStatus(tlsTxt, /^v=TLSRPTv1(\s|;|$)/i),
  };
}

export interface PropagationDetail {
  resolver: string; answers: string[] | null; ttl: number | null;
  ms: number | null; error?: string; match: boolean;
}
export async function fetchPropagationDetailed(
  domain: string, type: string, signal?: AbortSignal,
): Promise<{
  rows: PropagationDetail[]; percent: number; responded: number; tied: boolean;
  largestCount: number; distinctCount: number; hasRecords: boolean; hasMajority: boolean;
}> {
  const results = await Promise.all(LAB_RESOLVERS.map(async (resolver) => {
    try {
      const r = await dohFrom(resolver, domain, type, signal);
      if (r.status === 'error') {
        return { resolver: resolver.name, answers: null, ttl: null, ms: r.ms ?? null, error: r.error || 'DNS error' };
      }
      return {
        resolver: resolver.name,
        answers: r.answers.map((a) => a.data),
        ttl: r.answers.length ? Math.min(...r.answers.map((a) => a.ttl)) : null,
        ms: r.ms ?? null,
      };
    } catch (e: any) {
      if (isAbort(e, signal)) throw e;
      return {
        resolver: resolver.name, answers: null, ttl: null, ms: null,
        error: 'Request failed / timed out',
      };
    }
  }));
  const summary = propagationSummary(results.map((r) => ({ resolver: r.resolver, answers: r.answers })));
  return {
    rows: results.map((r, i) => ({ ...r, match: summary.matches[i] })),
    percent: summary.percent, responded: summary.responded, tied: summary.tied,
    largestCount: summary.largestCount, distinctCount: summary.distinctCount,
    hasRecords: summary.hasRecords, hasMajority: summary.hasMajority,
  };
}

export async function fetchSpeedRace(
  domain: string, signal?: AbortSignal, samplesPerResolver = 3,
): Promise<SpeedEntry[]> {
  const entries = await Promise.all(LAB_RESOLVERS.map(async (resolver): Promise<SpeedEntry> => {
    const samples: number[] = [];
    let errors = 0;
    for (let i = 0; i < samplesPerResolver; i++) {
      if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
      const started = performance.now();
      try {
        const r = await dohFrom(resolver, domain, 'A', signal, 6000);
        if (r.status === 'error') errors++;
        else samples.push(Math.round(performance.now() - started));
      } catch (e: any) {
        if (isAbort(e, signal)) throw e;
        errors++;
      }
    }
    return { resolver: resolver.name, samples, errors, medianMs: median(samples) };
  }));
  return rankSpeed(entries);
}

export interface HostCompareRow {
  host: string; a: string[] | null; aaaa: string[] | null; cname: string[] | null;
}
export async function fetchHostCompare(
  domain: string, signal?: AbortSignal,
): Promise<HostCompareRow[]> {
  const hosts = [domain, `www.${domain}`, `mail.${domain}`];
  return Promise.all(hosts.map(async (host) => {
    const [a, aaaa, cname] = await Promise.all([
      dohQuery(host, 'A', signal), dohQuery(host, 'AAAA', signal), dohQuery(host, 'CNAME', signal),
    ]);
    const vals = (r: DohResult) => (r.status === 'error' ? null : r.answers.map((x) => x.data));
    return { host, a: vals(a), aaaa: vals(aaaa), cname: vals(cname) };
  }));
}

export interface ReverseRow {
  ip: string; ptrName: string | null; ptrHosts: string[] | null;
  forwardIps: string[] | null; verdict: 'match' | 'mismatch' | 'no-ptr' | 'unknown';
}
export async function fetchReverse(ip: string, signal?: AbortSignal): Promise<ReverseRow> {
  const ptrName = reverseDnsName(ip);
  if (!ptrName) {
    return { ip, ptrName: null, ptrHosts: null, forwardIps: null, verdict: 'unknown' };
  }
  const ptr = await dohQuery(ptrName, 'PTR', signal);
  const ptrHosts = ptr.status === 'error' ? null
    : ptr.answers.map((a) => a.data.replace(/\.$/, ''));
  let forwardIps: string[] | null = null;
  if (ptrHosts && ptrHosts.length) {
    const forwards = await Promise.all(ptrHosts.slice(0, 4).flatMap((host) => [
      dohQuery(host, 'A', signal), dohQuery(host, 'AAAA', signal),
    ]));
    forwardIps = forwards.some((f) => f.status === 'error')
      && forwards.every((f) => f.status === 'error')
      ? null
      : forwards.flatMap((f) => f.answers.map((a) => a.data));
  }
  return { ip, ptrName, ptrHosts, forwardIps, verdict: fcrdnsVerdict(ip, ptrHosts, forwardIps) };
}

export interface DanglingCandidate {
  host: string; target: string; service: string | null;
  risk: DanglingRisk; detail: string; targetStatus: string;
}

export interface DnsLabResult {
  domain: string;
  fetchedAt: number;
  records: Record<string, DohResult>;
  email: EmailDeep;
  wildcard: boolean | null;
  wildcardProbeName: string;
  dangling: DanglingCandidate[];
  dnssec: {
    verdict: 'validated' | 'signed' | 'not-signed' | 'unknown';
    dsCount: number | null; dnskeyCount: number | null;
    ad: boolean | null; rrsigCount: number;
  };
  health: ReturnType<typeof dnsHealthScore>;
  propagation: Awaited<ReturnType<typeof fetchPropagationDetailed>>;
  speed: SpeedEntry[];
  hostCompare: HostCompareRow[];
  reverse: ReverseRow[];
}

export async function fetchDnsLab(
  domain: string,
  signal?: AbortSignal,
  onStage?: (stage: string) => void,
): Promise<DnsLabResult> {
  onStage?.('Querying all record types…');
  const recordResults = await Promise.all(
    DNS_RECORD_TYPES.map((type) => dohQuery(domain, type, signal)),
  );
  const records: Record<string, DohResult> = {};
  DNS_RECORD_TYPES.forEach((type, i) => { records[type] = recordResults[i]; });
  const vals = (type: string): string[] | null =>
    records[type].status === 'error' ? null : records[type].answers.map((a) => a.data);

  onStage?.('Checking email DNS, wildcard and host variants…');
  const probeName = `${randomLabel()}.${domain}`;
  const [email, wildcardProbe, hostCompare, propagation, speed] = await Promise.all([
    fetchEmailDeep(domain, vals('TXT'), signal),
    dohQuery(probeName, 'A', signal),
    fetchHostCompare(domain, signal),
    fetchPropagationDetailed(domain, 'A', signal),
    fetchSpeedRace(domain, signal),
  ]);
  const wildcard = wildcardVerdict(wildcardProbe);

  onStage?.('Checking CNAME targets and reverse DNS…');
  // Dangling candidates: root + www + mail CNAMEs.
  const cnameSources: { host: string; target: string }[] = [];
  for (const target of vals('CNAME') || []) cnameSources.push({ host: domain, target });
  for (const row of hostCompare.slice(1)) {
    for (const target of row.cname || []) cnameSources.push({ host: row.host, target });
  }
  const dangling: DanglingCandidate[] = await Promise.all(
    cnameSources.slice(0, 6).map(async ({ host, target }) => {
      const cleanTarget = target.replace(/\.$/, '');
      const [a, aaaa] = await Promise.all([
        dohQuery(cleanTarget, 'A', signal), dohQuery(cleanTarget, 'AAAA', signal),
      ]);
      const status = a.status === 'ok' || aaaa.status === 'ok' ? 'ok'
        : a.status === 'nxdomain' || aaaa.status === 'nxdomain' ? 'nxdomain'
        : a.status === 'error' && aaaa.status === 'error' ? 'error' : 'nodata';
      const risk = danglingCnameRisk(cleanTarget, status);
      return {
        host, target: cleanTarget, service: risk.service,
        risk: risk.risk, detail: risk.detail, targetStatus: status,
      };
    }),
  );

  const ips = [...(vals('A') || []), ...(vals('AAAA') || [])].slice(0, 8);
  const reverse = await Promise.all(ips.map((ip) => fetchReverse(ip, signal)));

  const dsCount = records.DS.status === 'error' ? null : records.DS.answers.length;
  const dnskeyCount = records.DNSKEY.status === 'error' ? null : records.DNSKEY.answers.length;
  const adKnown = [records.A, records.DNSKEY, records.DS].filter((r) => r.status !== 'error');
  const ad = adKnown.length ? adKnown.some((r) => r.ad) : null;
  const verdict = dnssecVerdict({ dsCount, dnskeyCount, ad });
  const rrsigCount = Math.max(records.A.rrsigCount, records.DNSKEY.rrsigCount, records.DS.rrsigCount);

  const wwwRow = hostCompare[1];
  const health = dnsHealthScore({
    nsCount: vals('NS') === null ? null : (vals('NS') || []).length,
    soaPresent: vals('SOA') === null ? null : (vals('SOA') || []).length > 0,
    ttls: [...records.A.answers, ...records.NS.answers].map((a) => a.ttl),
    ipv6Present: vals('AAAA') === null ? null : (vals('AAAA') || []).length > 0,
    dnssec: verdict,
    caaPresent: vals('CAA') === null ? null : (vals('CAA') || []).length > 0,
    spfStatus: email.spf.status,
    dmarcStatus: email.dmarc.status,
    wwwStatus: wwwConsistency({
      rootA: vals('A'), wwwA: wwwRow?.a ?? null, wwwCname: wwwRow?.cname ?? null, domain,
    }),
    wildcard,
  });

  return {
    domain, fetchedAt: Date.now(), records, email, wildcard,
    wildcardProbeName: probeName, dangling,
    dnssec: { verdict, dsCount, dnskeyCount, ad, rrsigCount },
    health, propagation, speed, hostCompare, reverse,
  };
}

/** Custom DoH JSON endpoint query. Throws with an honest message on failure. */
export async function fetchCustomResolver(
  baseUrl: string, name: string, type: string, signal?: AbortSignal,
): Promise<DohResult> {
  const url = customResolverUrl(baseUrl, name, type);
  const started = performance.now();
  let res: Response;
  try {
    res = await fetchWithTimeout(url, 8000, {
      headers: { accept: 'application/dns-json' },
    }, signal);
  } catch (e: any) {
    if (isAbort(e, signal)) throw e;
    throw new Error(
      'Request failed — the endpoint may be down, may not allow browser access (CORS), or may not speak DoH JSON.',
    );
  }
  if (!res.ok) throw new Error(`Endpoint returned HTTP ${res.status}.`);
  let data: any;
  try { data = await res.json(); } catch {
    throw new Error('Endpoint did not return JSON — not a DoH JSON API.');
  }
  const parsed = parseDohResponse(data, name, type, 'Custom resolver');
  parsed.ms = Math.round(performance.now() - started);
  return parsed;
}
