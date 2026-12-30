/* DNS Lab fetching — real DoH JSON queries only, no invented data.
   Primary resolver Cloudflare (AD flag + DNSKEY/RRSIG visible), Google
   fallback on network/HTTP failure. Propagation/speed use the same four
   CORS-verified resolvers as the dashboard: Google, Cloudflare, AliDNS,
   DNS.SB. Quad9 has no browser JSON API and is not claimed. */
import { fetchWithTimeout, DKIM_SELECTORS, DOH_RESOLVERS, dohJsonQuery } from './proService.ts';
import { parseDkimRecordInfo, parseDmarc, parseSpf, propagationVerdict } from './proLogic.ts';
import {
  DNS_RECORD_TYPES, parseDohResponse, randomLabel, wildcardVerdictMulti, caaRestrictsIssuance,
  danglingCnameRisk, countSpfLookups, findSpfRecord, findSpfRecords, isLikelySubdomain, parseTagRecord,
  reverseDnsName, fcrdnsVerdict, median, rankSpeed, dnssecVerdict, speedEntryNote,
  wwwConsistency, dnsHealthScore, customResolverUrl,
  type DohResult, type SpeedEntry, type CheckStatus, type DanglingRisk,
} from './dnsLabLogic.ts';

/** Same array object as the dashboard's DOH_RESOLVERS — one resolver
 *  set, one verdict logic, no dashboard-vs-Lab contradiction. */
export const LAB_RESOLVERS = DOH_RESOLVERS;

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

/** One DoH query: Cloudflare -> Google -> AliDNS fallback (shared
 *  dohJsonQuery core). Never throws except caller abort. */
export async function dohQuery(
  name: string, type: string, signal?: AbortSignal,
): Promise<DohResult> {
  const result = await dohJsonQuery(name, type, { signal, timeoutMs: 7000 });
  if (!result.ok || !result.data) {
    return {
      name, type, status: 'error', rcode: result.rcode ?? null, ad: false,
      answers: [], allAnswers: [], rrsigCount: 0, raw: result.data ?? null,
      fetchedAt: Date.now(), resolver: result.resolver || '',
      error: result.error || 'All resolvers failed or timed out — status unknown.',
      ms: result.ms,
    };
  }
  const parsed = parseDohResponse(result.data, name, type, result.resolver || '');
  parsed.ms = result.ms;
  return parsed;
}

export interface EmailDeep {
  spf: {
    status: CheckStatus; record: string | null; detail: string;
    lookupCount: number | null; overLimit: boolean; countUnknown: boolean;
    chain: { domain: string; mechanisms: number }[]; loops: string[];
  };
  dmarc: { status: CheckStatus; record: string | null; detail: string; tags: Record<string, string> };
  dkim: {
    foundSelectors: string[]; testedSelectors: string[];
    /** Selectors with a key only in t=y testing mode (not production). */
    testingSelectors: string[];
    /** true only when EVERY selector answered — partial failure is unknown. */
    known: boolean;
    /** 'warn' = missing but softened because SPF + DMARC pass. */
    status: 'pass' | 'warn' | 'missing' | 'unknown';
  };
  bimi: TagStatusResult;
  mtaSts: TagStatusResult;
  tlsRpt: TagStatusResult;
}

async function txtAt(name: string, signal?: AbortSignal): Promise<string[] | null> {
  const r = await dohQuery(name, 'TXT', signal);
  if (r.status === 'error') return null;
  return r.answers.map((a) => a.data);
}

export interface TagStatusResult {
  /** 'incomplete' = version tag present but a required tag is missing —
   *  never a green "present". */
  status: 'present' | 'incomplete' | 'missing' | 'unknown';
  record: string | null;
  tags: Record<string, string>;
  detail: string;
}

function tagStatus(
  records: string[] | null, prefix: RegExp,
  required: { tag: string; valid: (value: string) => boolean; label: string },
): TagStatusResult {
  if (records === null) {
    return { status: 'unknown', record: null, tags: {}, detail: 'Lookup failed — status unknown.' };
  }
  const record = records.find((t) => prefix.test(t.trim())) || null;
  if (!record) return { status: 'missing', record: null, tags: {}, detail: 'No record found.' };
  const tags = parseTagRecord(record);
  const value = tags[required.tag] || '';
  if (!value || !required.valid(value)) {
    return {
      status: 'incomplete', record, tags,
      detail: `Record present but incomplete — missing/invalid ${required.label}, so it will not work as published.`,
    };
  }
  return { status: 'present', record, tags, detail: 'Record present with required tags.' };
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
      return { selector, known: records !== null, info: records ? parseDkimRecordInfo(records) : null };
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
      const allSpf = findSpfRecords(rootTxt);
      const counted = await countSpfLookups(record, (d) => txtAt(d, signal), {
        rootDomain: domain,
        extraRecords: allSpf.slice(1),
      });
      const incomplete = counted.unknown || counted.loops.length > 0;
      spf = {
        // Unknown nested count could exceed 10 (permerror) — never a pass.
        status: counted.overLimit || incomplete ? 'warn' : status,
        record,
        detail: counted.overLimit
          ? `${parsed.detail} But it needs ${counted.count} DNS lookups — over the RFC 7208 limit of 10, receivers may return permerror.`
          : incomplete
            ? `${parsed.detail} But the DNS-lookup count is incomplete (${counted.count} counted so far${counted.loops.length ? `, loop via ${counted.loops.join(', ')}` : ', a nested include lookup failed'}) — the real count is unknown and could exceed the RFC 7208 limit of 10.`
            : parsed.detail,
        lookupCount: counted.count, overLimit: counted.overLimit,
        countUnknown: counted.unknown, chain: counted.chain, loops: counted.loops,
      };
    }
  }

  const dmarcParsed = dmarcTxt === null ? null : parseDmarc(dmarcTxt);
  const dmarcRecord = dmarcTxt?.find((t) => /^v=DMARC1(\s|;|$)/i.test(t.trim())) || null;

  const dkimFound = dkimResults.filter((r) => r.info?.record).map((r) => r.selector);
  const dkimKnownAll = dkimResults.every((r) => r.known);
  const dmarcStatus: CheckStatus = dmarcParsed === null ? 'unknown'
    : dmarcParsed.status === 'pass' ? 'pass'
    : dmarcParsed.status === 'warn' ? 'warn' : 'fail';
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
      foundSelectors: dkimFound,
      testedSelectors: DKIM_SELECTORS,
      testingSelectors: dkimResults
        .filter((r) => !r.info?.record && r.info?.testingRecord)
        .map((r) => r.selector),
      known: dkimKnownAll,
      // Missing DKIM = warning when SPF + DMARC pass, never a hard fail.
      status: dkimFound.length > 0 ? 'pass'
        : !dkimKnownAll ? 'unknown'
        : spf.status === 'pass' && dmarcStatus === 'pass' ? 'warn' : 'missing',
    },
    bimi: tagStatus(bimiTxt, /^v=BIMI1(\s|;|$)/i, {
      tag: 'l', label: 'l= logo URI',
      valid: (v) => /^https:\/\/\S+$/i.test(v),
    }),
    mtaSts: tagStatus(mtaTxt, /^v=STSv1(\s|;|$)/i, {
      tag: 'id', label: 'id= policy id',
      valid: (v) => /^[A-Za-z0-9_-]{1,64}$/.test(v),
    }),
    tlsRpt: tagStatus(tlsTxt, /^v=TLSRPTv1(\s|;|$)/i, {
      tag: 'rua', label: 'rua= report destination',
      valid: (v) => v.split(',').every((u) => /^(mailto:|https:\/\/)\S+$/i.test(u.trim())),
    }),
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
  /** Shared verdict headline — identical wording to the dashboard. */
  headline: string;
  summary: ReturnType<typeof propagationVerdict>['summary'];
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
        ttl: (() => {
          const ttls = r.answers.map((a) => a.ttl).filter((t): t is number => t !== null);
          return ttls.length ? Math.min(...ttls) : null;
        })(),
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
  const { summary, headline } = propagationVerdict(
    results.map((r) => ({ resolver: r.resolver, answers: r.answers })),
  );
  return {
    rows: results.map((r, i) => ({ ...r, match: summary.matches[i] })),
    percent: summary.percent, responded: summary.responded, tied: summary.tied,
    largestCount: summary.largestCount, distinctCount: summary.distinctCount,
    hasRecords: summary.hasRecords, hasMajority: summary.hasMajority,
    headline, summary,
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
      // Cache-bust: a unique nonce label per sample, so the resolver
      // cannot answer from cache (the old race showed cached ~3ms).
      // This measures NXDOMAIN/wildcard resolution for a fresh name —
      // labelled honestly in the entry note, not sold as A-record time.
      const nonceName = `${randomLabel()}.${domain}`;
      const started = performance.now();
      try {
        const r = await dohFrom(resolver, nonceName, 'A', signal, 6000);
        if (r.status === 'error') errors++;
        else samples.push(Math.round(performance.now() - started));
      } catch (e: any) {
        if (isAbort(e, signal)) throw e;
        errors++;
      }
    }
    const medianMs = median(samples);
    const { note, cachedLikely } = speedEntryNote(medianMs, 'nonce-label');
    return {
      resolver: resolver.name, samples, errors, medianMs,
      note, cachedLikely, queryMode: 'nonce-label' as const,
    };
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
  let forwardComplete = true;
  if (ptrHosts && ptrHosts.length) {
    const forwards = await Promise.all(ptrHosts.slice(0, 4).flatMap((host) => [
      dohQuery(host, 'A', signal), dohQuery(host, 'AAAA', signal),
    ]));
    forwardIps = forwards.flatMap((f) => f.answers.map((a) => a.data));
    // Any forward error (or unchecked PTR hosts beyond the cap) + no
    // match is UNKNOWN — the matching address may be in the part that
    // failed. Only a complete forward set can prove mismatch.
    forwardComplete = forwards.every((f) => f.status !== 'error') && ptrHosts.length <= 4;
    if (!forwardComplete && forwardIps.length === 0 &&
        forwards.every((f) => f.status === 'error')) {
      forwardIps = null;
    }
  }
  return {
    ip, ptrName, ptrHosts, forwardIps,
    verdict: fcrdnsVerdict(ip, ptrHosts, forwardIps, forwardComplete),
  };
}

export interface DanglingCandidate {
  host: string; target: string; service: string | null;
  risk: DanglingRisk; detail: string; targetStatus: string;
}

export interface DnsLabResult {
  domain: string;
  fetchedAt: number;
  /** Domain does not exist — health/DNSSEC/email verdicts are unknown. */
  nxdomain: boolean;
  /** Likely subdomain: health score carries an apex caveat. */
  isSubdomain: boolean;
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

  const probeName = `${randomLabel()}.${domain}`;
  const nxdomain = records.A.status === 'nxdomain' || records.NS.status === 'nxdomain';
  let email: EmailDeep;
  let hostCompare: HostCompareRow[];
  let propagation: Awaited<ReturnType<typeof fetchPropagationDetailed>>;
  let speed: SpeedEntry[];
  let wildcard: boolean | null;
  if (nxdomain) {
    // Nonexistent domain: skip email/host-compare/speed/wildcard queries
    // entirely (data diet + no meaningless verdicts). Propagation still
    // runs so the user sees every resolver agree it does not exist.
    onStage?.('Domain does not exist — checking propagation…');
    const naTag: TagStatusResult = {
      status: 'unknown', record: null, tags: {},
      detail: 'Domain does not exist (NXDOMAIN) — not applicable.',
    };
    email = {
      spf: {
        status: 'unknown', record: null,
        detail: 'Domain does not exist (NXDOMAIN) — SPF not applicable.',
        lookupCount: null, overLimit: false, countUnknown: true, chain: [], loops: [],
      },
      dmarc: {
        status: 'unknown', record: null,
        detail: 'Domain does not exist (NXDOMAIN) — DMARC not applicable.', tags: {},
      },
      dkim: {
        foundSelectors: [], testedSelectors: DKIM_SELECTORS,
        testingSelectors: [], known: false, status: 'unknown',
      },
      bimi: naTag, mtaSts: naTag, tlsRpt: naTag,
    };
    hostCompare = [domain, `www.${domain}`, `mail.${domain}`]
      .map((host) => ({ host, a: null, aaaa: null, cname: null }));
    speed = [];
    wildcard = null;
    propagation = await fetchPropagationDetailed(domain, 'A', signal);
  } else {
    onStage?.('Checking email DNS, wildcard and host variants…');
    const [emailResult, wildcardProbes, hostCompareResult, propagationResult, speedResult] =
      await Promise.all([
        fetchEmailDeep(domain, vals('TXT'), signal),
        Promise.all([dohQuery(probeName, 'A', signal), dohQuery(probeName, 'AAAA', signal)]),
        fetchHostCompare(domain, signal),
        fetchPropagationDetailed(domain, 'A', signal),
        fetchSpeedRace(domain, signal),
      ]);
    email = emailResult;
    hostCompare = hostCompareResult;
    propagation = propagationResult;
    speed = speedResult;
    wildcard = wildcardVerdictMulti(wildcardProbes);
  }
  if (nxdomain) {
    // A nonexistent domain has no email/DNSSEC posture to grade.
    email.spf = {
      status: 'unknown', record: null,
      detail: 'Domain does not exist (NXDOMAIN) — SPF not applicable.',
      lookupCount: null, overLimit: false, countUnknown: true, chain: [], loops: [],
    };
    email.dmarc = {
      status: 'unknown', record: null,
      detail: 'Domain does not exist (NXDOMAIN) — DMARC not applicable.', tags: {},
    };
    email.dkim = {
      foundSelectors: [], testedSelectors: DKIM_SELECTORS,
      testingSelectors: [], known: false, status: 'unknown',
    };
    const naTag: TagStatusResult = {
      status: 'unknown', record: null, tags: {},
      detail: 'Domain does not exist (NXDOMAIN) — not applicable.',
    };
    email.bimi = naTag;
    email.mtaSts = naTag;
    email.tlsRpt = naTag;
  }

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
      // NXDOMAIN is name-level (definitive); an error in one family with
      // only nodata in the other is unknown, never low/medium risk.
      const status = a.status === 'ok' || aaaa.status === 'ok' ? 'ok'
        : a.status === 'nxdomain' || aaaa.status === 'nxdomain' ? 'nxdomain'
        : a.status === 'error' || aaaa.status === 'error' ? 'error' : 'nodata';
      const risk = danglingCnameRisk(cleanTarget, status);
      return {
        host, target: cleanTarget, service: risk.service,
        risk: risk.risk, detail: risk.detail, targetStatus: status,
      };
    }),
  );

  const ips = [...(vals('A') || []), ...(vals('AAAA') || [])].slice(0, 8);
  const reverse = await Promise.all(ips.map((ip) => fetchReverse(ip, signal)));

  const dsCount = nxdomain || records.DS.status === 'error' ? null : records.DS.answers.length;
  const dnskeyCount = nxdomain || records.DNSKEY.status === 'error' ? null : records.DNSKEY.answers.length;
  const adKnown = [records.A, records.DNSKEY, records.DS].filter((r) => r.status !== 'error');
  const ad = nxdomain ? null : adKnown.length ? adKnown.some((r) => r.ad) : null;
  const verdict = nxdomain ? 'unknown' : dnssecVerdict({ dsCount, dnskeyCount, ad });
  const rrsigCount = Math.max(records.A.rrsigCount, records.DNSKEY.rrsigCount, records.DS.rrsigCount);

  const wwwRow = hostCompare[1];
  const caa = caaRestrictsIssuance(vals('CAA'));
  const health = dnsHealthScore({
    nxdomain,
    domain,
    nsCount: vals('NS') === null ? null : (vals('NS') || []).length,
    soaPresent: vals('SOA') === null ? null : (vals('SOA') || []).length > 0,
    ttls: [...records.A.answers, ...records.NS.answers].map((a) => a.ttl),
    ipv6Present: vals('AAAA') === null ? null : (vals('AAAA') || []).length > 0,
    dnssec: verdict,
    caaPresent: nxdomain ? null : caa.restricts,
    caaDetail: nxdomain
      ? 'Domain does not exist (NXDOMAIN) — not applicable.'
      : caa.restricts === null
        ? 'CAA lookup failed — unknown.'
        : caa.restricts
          ? 'CAA restricts who may issue certificates.'
          : caa.iodefOnly
            ? 'CAA has only an iodef reporting address — it restricts nothing, any CA may still issue certificates.'
            : (vals('CAA') || []).length > 0
              ? 'CAA records present but none restrict issuance (no issue/issuewild) — any CA may issue certificates.'
              : 'No CAA — any CA may issue certificates.',
    spfStatus: email.spf.status,
    spfDetail: email.spf.detail,
    dmarcStatus: email.dmarc.status,
    wwwStatus: wwwConsistency({
      rootA: vals('A'), wwwA: wwwRow?.a ?? null, wwwCname: wwwRow?.cname ?? null, domain,
    }),
    wildcard,
  });

  return {
    domain, fetchedAt: Date.now(), nxdomain, isSubdomain: isLikelySubdomain(domain),
    records, email, wildcard: nxdomain ? null : wildcard,
    wildcardProbeName: probeName, dangling,
    dnssec: { verdict, dsCount, dnskeyCount, ad, rrsigCount: nxdomain ? 0 : rrsigCount },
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
