/* DNS Lab pure logic — no fetching here, everything unit-testable.
   Honesty rules: unknown never counts as pass; a takeover "risk" is never
   a definite verdict; DNSSEC "validated" needs AD flag + DS/DNSKEY. */
import {
  classifyIpAddress, isPrivateIpAddress, normalizeIpAddress,
  normalizeTxtRecord, sanitizeInput,
} from './proLogic.ts';

export { propagationSummary, propagationHeadline, propagationVerdict } from './proLogic.ts';

export const DNS_RECORD_TYPES = [
  'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'SRV', 'CAA', 'PTR',
  'HTTPS', 'SVCB', 'DS', 'DNSKEY', 'TLSA', 'SSHFP', 'NAPTR',
] as const;
export type DnsRecordType = (typeof DNS_RECORD_TYPES)[number];

export const DNS_TYPE_CODES: Record<string, number> = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28,
  SRV: 33, NAPTR: 35, DS: 43, RRSIG: 46, DNSKEY: 48, SSHFP: 44,
  TLSA: 52, SVCB: 64, HTTPS: 65, CAA: 257,
};

export interface DohAnswer { name: string; type: number; /** null = resolver sent no usable TTL (unknown, not 0). */ ttl: number | null; data: string }
export type DohStatus = 'ok' | 'nodata' | 'nxdomain' | 'error';
export interface DohResult {
  name: string;
  type: string;
  status: DohStatus;
  rcode: number | null;
  ad: boolean;
  answers: DohAnswer[];      // answers of the requested type only
  allAnswers: DohAnswer[];   // everything (CNAME chain, RRSIG, …)
  rrsigCount: number;
  error?: string;
  raw: unknown;
  fetchedAt: number;
  resolver: string;
  ms?: number;
}

const RCODE_NAMES: Record<number, string> = {
  0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN',
  4: 'NOTIMP', 5: 'REFUSED',
};
export function rcodeName(rcode: number | null): string {
  if (rcode === null) return 'UNKNOWN';
  return RCODE_NAMES[rcode] || `RCODE ${rcode}`;
}

function cleanData(type: string, data: string): string {
  const d = String(data || '').trim();
  // Join quoted TXT chunks and drop stray base64 fragments ('Z29vZ2xl');
  // normalizeTxtRecord returns null for junk, mapped to '' and filtered.
  if (type === 'TXT') return normalizeTxtRecord(d) || '';
  return d;
}

/** Parse a DoH JSON response (Google/Cloudflare/AliDNS/DNS.SB shape). */
export function parseDohResponse(
  data: any,
  name: string,
  type: string,
  resolver = '',
  fetchedAt = Date.now(),
): DohResult {
  const base: DohResult = {
    name, type, status: 'error', rcode: null, ad: false,
    answers: [], allAnswers: [], rrsigCount: 0, raw: data ?? null,
    fetchedAt, resolver,
  };
  if (!data || typeof data !== 'object' || typeof data.Status !== 'number') {
    return { ...base, error: 'Resolver returned an unreadable response.' };
  }
  const code = DNS_TYPE_CODES[type];
  const all: DohAnswer[] = (Array.isArray(data.Answer) ? data.Answer : [])
    .filter((a: any) => a && typeof a.data === 'string' && typeof a.type === 'number')
    .map((a: any) => ({
      name: String(a.name || name).replace(/\.$/, ''),
      type: a.type,
      ttl: typeof a.TTL === 'number' && Number.isFinite(a.TTL) && a.TTL >= 0 ? a.TTL : null,
      // Strip TXT quotes by the ANSWER's own type, so TXT records shown
      // inside other queries are not displayed with literal quotes.
      data: cleanData(a.type === DNS_TYPE_CODES.TXT ? 'TXT' : type, a.data),
    }))
    // Junk TXT fragments (cleaned to '') never reach the UI or verdicts.
    .filter((a) => a.data !== '');
  const answers = code ? all.filter((a) => a.type === code) : [];
  const rcode = data.Status;
  let status: DohStatus;
  let error: string | undefined;
  if (data.TC === true) {
    // Truncated answer set is incomplete — unknown, never a full verdict.
    status = 'error'; error = 'DNS answer truncated (TC flag) — status unknown.';
  } else if (rcode === 3) status = 'nxdomain';
  else if (rcode !== 0) { status = 'error'; error = `DNS ${rcodeName(rcode)} (status ${rcode}).`; }
  else status = answers.length > 0 ? 'ok' : 'nodata';
  return {
    ...base, status, rcode, error,
    ad: data.AD === true,
    answers, allAnswers: all,
    rrsigCount: all.filter((a) => a.type === DNS_TYPE_CODES.RRSIG).length,
  };
}

export function digCommand(name: string, type: string): string {
  return `dig ${name} ${type} +noall +answer`;
}

/** Seconds of TTL left at `now`; never negative. */
export function ttlRemaining(
  ttl: number | null | undefined, fetchedAt: number, now = Date.now(),
): number | null {
  if (ttl === null || ttl === undefined || !Number.isFinite(ttl)) return null;
  if (ttl <= 0) return 0;
  if (!Number.isFinite(fetchedAt) || !Number.isFinite(now)) return null;
  // A future fetchedAt (clock skew) must not inflate the TTL.
  const elapsed = Math.max(0, (now - fetchedAt) / 1000);
  return Math.max(0, Math.round(ttl - elapsed));
}

export function formatTtl(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return 'unknown';
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

/* ---------------- DNS health score ---------------- */
export type CheckStatus = 'pass' | 'warn' | 'fail' | 'unknown';
export interface HealthCheck {
  id: string; label: string; status: CheckStatus;
  points: number; max: number; detail: string;
}
export interface HealthInput {
  nsCount: number | null;          // null = unknown
  soaPresent: boolean | null;
  ttls: (number | null)[] | null;  // TTLs of A/NS answers (null = unknown TTL)
  /** Domain does not exist — no health score may be awarded at all. */
  nxdomain?: boolean;
  /** Used only for the apex caveat on likely subdomains. */
  domain?: string;
  ipv6Present: boolean | null;
  dnssec: 'validated' | 'signed' | 'not-signed' | 'unknown';
  /** true ONLY when an issue/issuewild tag restricts issuance.
   *  iodef-only CAA restricts nothing and must not pass. */
  caaPresent: boolean | null;
  /** Optional honest CAA detail (e.g. iodef-only) overriding the default. */
  caaDetail?: string;
  spfStatus: CheckStatus;
  /** Optional honest SPF detail (e.g. ~all softfail, unknown count). */
  spfDetail?: string;
  dmarcStatus: CheckStatus;
  wildcard: boolean | null;        // true = wildcard ON (warn)
}

export function dnsHealthScore(input: HealthInput): {
  score: number | null; earned: number; available: number;
  unknownCount: number; knownCount: number; partial: boolean;
  caveat: string | null; checks: HealthCheck[];
} {
  if (input.nxdomain) {
    const labels: [string, string, number][] = [
      ['ns', 'Nameservers', 15], ['soa', 'SOA record', 10], ['ttl', 'TTL sanity', 10],
      ['ipv6', 'IPv6 (AAAA)', 10], ['dnssec', 'DNSSEC', 15], ['caa', 'CAA record', 10],
      ['spf', 'SPF', 10], ['dmarc', 'DMARC', 10],
      ['wildcard', 'Wildcard DNS', 5],
    ];
    return {
      score: null, earned: 0, available: 0, unknownCount: labels.length,
      knownCount: 0, partial: true,
      caveat: 'This domain does not exist (NXDOMAIN), so there is no DNS health to score.',
      checks: labels.map(([id, label, max]) => ({
        id, label, status: 'unknown' as CheckStatus, points: 0, max,
        detail: 'Domain does not exist (NXDOMAIN) — not applicable.',
      })),
    };
  }
  const checks: HealthCheck[] = [];
  const add = (id: string, label: string, max: number, status: CheckStatus, detail: string) => {
    const points = status === 'pass' ? max : status === 'warn' ? Math.round(max / 2) : 0;
    checks.push({ id, label, status, points, max, detail });
  };

  if (input.nsCount === null) add('ns', 'Nameservers', 15, 'unknown', 'NS lookup failed — unknown.');
  else if (input.nsCount >= 2) add('ns', 'Nameservers', 15, 'pass', `${input.nsCount} nameservers (redundant).`);
  else if (input.nsCount === 1) add('ns', 'Nameservers', 15, 'warn', 'Only 1 nameserver — no redundancy.');
  else add('ns', 'Nameservers', 15, 'fail', 'No NS records found.');

  if (input.soaPresent === null) add('soa', 'SOA record', 10, 'unknown', 'SOA lookup failed — unknown.');
  else add('soa', 'SOA record', 10, input.soaPresent ? 'pass' : 'fail',
    input.soaPresent ? 'SOA record present.' : 'No SOA record found.');

  const knownTtls = (input.ttls || []).filter(
    (t): t is number => typeof t === 'number' && Number.isFinite(t),
  );
  if (knownTtls.length === 0) {
    add('ttl', 'TTL sanity', 10, 'unknown', 'No TTL data to judge.');
  } else {
    const bad = knownTtls.filter((t) => t < 60 || t > 86400);
    if (bad.length === 0) add('ttl', 'TTL sanity', 10, 'pass', 'TTLs within 60s–24h.');
    else add('ttl', 'TTL sanity', 10, 'warn',
      `Some TTLs outside 60s–24h (${[...new Set(bad.map(formatTtl))].join(', ')}). Very low TTL = more queries; very high = slow changes.`);
  }

  if (input.ipv6Present === null) add('ipv6', 'IPv6 (AAAA)', 10, 'unknown', 'AAAA lookup failed — unknown.');
  else add('ipv6', 'IPv6 (AAAA)', 10, input.ipv6Present ? 'pass' : 'warn',
    input.ipv6Present ? 'AAAA record present.' : 'No AAAA record — IPv6 visitors use IPv4.');

  if (input.dnssec === 'validated') add('dnssec', 'DNSSEC', 15, 'pass', 'Signed and validated (AD flag set).');
  else if (input.dnssec === 'signed') add('dnssec', 'DNSSEC', 15, 'warn', 'DS/DNSKEY present but resolver did not validate (no AD flag).');
  else if (input.dnssec === 'not-signed') add('dnssec', 'DNSSEC', 15, 'fail', 'Not signed (no DS/DNSKEY).');
  else add('dnssec', 'DNSSEC', 15, 'unknown', 'DNSSEC lookup failed — unknown.');

  if (input.caaPresent === null) add('caa', 'CAA record', 10, 'unknown', input.caaDetail || 'CAA lookup failed — unknown.');
  else add('caa', 'CAA record', 10, input.caaPresent ? 'pass' : 'warn',
    input.caaDetail || (input.caaPresent
      ? 'CAA restricts who may issue certificates.'
      : 'No CAA — any CA may issue certificates.'));

  add('spf', 'SPF', 10, input.spfStatus,
    input.spfDetail || (input.spfStatus === 'pass' ? 'SPF present and strict (-all).'
      : input.spfStatus === 'warn' ? 'SPF present but weak, invalid, or its lookup count is unknown.'
      : input.spfStatus === 'fail' ? 'No SPF record.' : 'SPF status unknown.'));
  add('dmarc', 'DMARC', 10, input.dmarcStatus,
    input.dmarcStatus === 'pass' ? 'DMARC enforcing (quarantine/reject).'
      : input.dmarcStatus === 'warn' ? 'DMARC monitoring only or invalid.'
      : input.dmarcStatus === 'fail' ? 'No DMARC record.' : 'DMARC status unknown.');

  if (input.wildcard === null) add('wildcard', 'Wildcard DNS', 5, 'unknown', 'Wildcard probe failed — unknown.');
  else add('wildcard', 'Wildcard DNS', 5, input.wildcard ? 'warn' : 'pass',
    input.wildcard
      ? 'Wildcard ON — every random subdomain resolves. Convenient, but hides typos and can mask dangling hosts.'
      : 'No wildcard — random subdomains do not resolve.');

  const known = checks.filter((c) => c.status !== 'unknown');
  const earned = known.reduce((a, c) => a + c.points, 0);
  const available = known.reduce((a, c) => a + c.max, 0);
  // Rescaling 1 known check to 100/100 invents confidence. Below half the
  // total weight (95) known, the honest score is null ("not enough data").
  const subdomain = input.domain ? isLikelySubdomain(input.domain) : false;
  return {
    score: available < 48 ? null : Math.round((earned / available) * 100),
    earned, available,
    unknownCount: checks.length - known.length,
    knownCount: known.length,
    partial: available < 95,
    caveat: subdomain
      ? 'This looks like a subdomain — NS, SOA, SPF and DMARC are judged at the apex domain, so this score understates the real setup. Test the apex domain for the true health score.'
      : null,
    checks,
  };
}

const SECOND_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.bd', 'net.bd', 'org.bd', 'gov.bd',
  'edu.bd', 'ac.bd', 'co.in', 'com.au', 'net.au', 'org.au', 'co.jp', 'com.br',
  'com.cn', 'com.tw', 'co.kr', 'com.mx', 'com.ar', 'co.za', 'com.sg', 'com.hk',
]);

/** Heuristic: more labels than an apex (allowing common co.uk-style
 *  second-level suffixes). Used only to caveat the health score. */
export function isLikelySubdomain(domain: string): boolean {
  const labels = String(domain || '').trim().toLowerCase().replace(/\.+$/, '').split('.').filter(Boolean);
  if (labels.length <= 2) return false;
  if (labels.length === 3 && SECOND_LEVEL_SUFFIXES.has(labels.slice(1).join('.'))) return false;
  return true;
}

/* ---------------- DNSSEC verdict ---------------- */
export type DnssecVerdict = 'validated' | 'signed' | 'not-signed' | 'unknown';
export function dnssecVerdict(input: {
  dsCount: number | null; dnskeyCount: number | null;
  ad: boolean | null; rrsigCount?: number;
}): DnssecVerdict {
  const { dsCount, dnskeyCount, ad } = input;
  if (dsCount === null && dnskeyCount === null) return 'unknown';
  const signed = (dsCount ?? 0) > 0 || (dnskeyCount ?? 0) > 0;
  if (!signed) {
    // One side unknown + other empty is not proof of "not signed".
    if (dsCount === null || dnskeyCount === null) return 'unknown';
    return 'not-signed';
  }
  return ad === true ? 'validated' : 'signed';
}

/* ---------------- Wildcard ---------------- */
export function wildcardVerdict(probe: DohResult | null): boolean | null {
  if (!probe || probe.status === 'error') return null;
  if (probe.status === 'nxdomain' || probe.status === 'nodata') {
    // A CNAME in the chain still means the random name resolved.
    return probe.allAnswers.some((a) => a.type === DNS_TYPE_CODES.CNAME) ? true : false;
  }
  return probe.answers.length > 0 ||
    probe.allAnswers.some((a) => a.type === DNS_TYPE_CODES.CNAME);
}

/** Does this CAA set actually restrict issuance? Only issue/issuewild do;
 *  iodef is a reporting address and restricts nothing. */
export function caaRestrictsIssuance(records: string[] | null): {
  restricts: boolean | null; iodefOnly: boolean; tags: string[];
} {
  if (records === null) return { restricts: null, iodefOnly: false, tags: [] };
  const tags = records.map((r) => {
    const m = String(r || '').trim().match(/^\d+\s+(\S+)\s+/);
    return m ? m[1].toLowerCase() : '';
  }).filter(Boolean);
  const restricts = tags.some((t) => t === 'issue' || t === 'issuewild');
  return { restricts, iodefOnly: !restricts && tags.includes('iodef'), tags };
}

/** Wildcard from A + AAAA probes: any resolved = ON; any unknown with no
 *  positive = unknown (an AAAA-only wildcard must not read "off"). */
export function wildcardVerdictMulti(probes: (DohResult | null)[]): boolean | null {
  const verdicts = probes.map((probe) => wildcardVerdict(probe));
  if (verdicts.some((v) => v === true)) return true;
  if (verdicts.length === 0 || verdicts.some((v) => v === null)) return null;
  return false;
}

export function randomLabel(rand: () => number = Math.random): string {
  let s = '';
  for (let i = 0; i < 16; i++) s += 'abcdefghijklmnopqrstuvwxyz0123456789'[Math.floor(rand() * 36) % 36];
  return `checkhost-wildcard-${s}`;
}

/* ---------------- Dangling CNAME / takeover risk ---------------- */
export const TAKEOVER_FINGERPRINTS: { suffix: string; service: string }[] = [
  { suffix: 'github.io', service: 'GitHub Pages' },
  { suffix: 'herokuapp.com', service: 'Heroku' },
  { suffix: 'herokudns.com', service: 'Heroku' },
  { suffix: 's3.amazonaws.com', service: 'Amazon S3' },
  { suffix: 's3-website', service: 'Amazon S3 website' },
  { suffix: 'azurewebsites.net', service: 'Azure App Service' },
  { suffix: 'cloudapp.net', service: 'Azure CloudApp' },
  { suffix: 'cloudapp.azure.com', service: 'Azure' },
  { suffix: 'trafficmanager.net', service: 'Azure Traffic Manager' },
  { suffix: 'blob.core.windows.net', service: 'Azure Blob' },
  { suffix: 'pages.dev', service: 'Cloudflare Pages' },
  { suffix: 'netlify.app', service: 'Netlify' },
  { suffix: 'gitbook.io', service: 'GitBook' },
  { suffix: 'ghost.io', service: 'Ghost' },
  { suffix: 'pantheonsite.io', service: 'Pantheon' },
  { suffix: 'wpengine.com', service: 'WP Engine' },
  { suffix: 'fastly.net', service: 'Fastly' },
  { suffix: 'myshopify.com', service: 'Shopify' },
  { suffix: 'tumblr.com', service: 'Tumblr' },
  { suffix: 'bitbucket.io', service: 'Bitbucket' },
  { suffix: 'surge.sh', service: 'Surge' },
  { suffix: 'readthedocs.io', service: 'Read the Docs' },
  { suffix: 'zendesk.com', service: 'Zendesk' },
  { suffix: 'freshdesk.com', service: 'Freshdesk' },
  { suffix: 'helpscoutdocs.com', service: 'Help Scout' },
  { suffix: 'unbouncepages.com', service: 'Unbounce' },
  { suffix: 'launchrock.com', service: 'LaunchRock' },
  { suffix: 'bigcartel.com', service: 'Big Cartel' },
  { suffix: 'firebaseapp.com', service: 'Firebase' },
  { suffix: 'web.app', service: 'Firebase' },
];

export function takeoverService(target: string): string | null {
  const host = String(target || '').trim().toLowerCase().replace(/\.$/, '');
  for (const f of TAKEOVER_FINGERPRINTS) {
    if (f.suffix === 's3-website') {
      // bucket.s3-website-us-east-1.amazonaws.com / bucket.s3-website.amazonaws.com
      if (/\.s3-website[.-]/.test(host) && host.endsWith('.amazonaws.com')) return f.service;
      continue;
    }
    if (host === f.suffix || host.endsWith(`.${f.suffix}`)) return f.service;
  }
  return null;
}

export type DanglingRisk = 'high' | 'medium' | 'low' | 'unknown';
export function danglingCnameRisk(
  target: string,
  targetStatus: DohStatus | null,
): { risk: DanglingRisk; service: string | null; detail: string } {
  const service = takeoverService(target);
  if (targetStatus === null || targetStatus === 'error') {
    return { risk: 'unknown', service, detail: 'Target lookup failed — risk unknown.' };
  }
  if (targetStatus === 'nxdomain') {
    return service
      ? { risk: 'high', service, detail: `CNAME points to ${service} but the target does not exist (NXDOMAIN). If that name can be re-registered there, someone could take over this host. Verify with the provider — this is a risk warning, not proof.` }
      : { risk: 'medium', service, detail: 'CNAME target does not exist (NXDOMAIN) — dangling record. Remove it or fix the target.' };
  }
  if (targetStatus === 'nodata') {
    return service
      ? { risk: 'medium', service, detail: `CNAME points to ${service}; target exists but returns no address records. Check the service is still claimed/configured.` }
      : { risk: 'low', service, detail: 'Target exists but has no address records right now.' };
  }
  return {
    risk: 'low', service,
    detail: service
      ? `Points to ${service} and resolves — no dangling signal.`
      : 'Target resolves — no dangling signal.',
  };
}

/* ---------------- SPF lookup counting (RFC 7208: max 10) ---------------- */
export interface SpfMechanism { kind: string; domain: string | null; raw: string }
export function spfLookupMechanisms(record: string): SpfMechanism[] {
  const terms = String(record || '').trim().split(/\s+/).filter(Boolean);
  const out: SpfMechanism[] = [];
  for (const term of terms) {
    const t = term.replace(/^[+\-~?]/, '');
    const lower = t.toLowerCase();
    const normDomain = (s: string) => s.split('/')[0].toLowerCase().replace(/\.$/, '');
    if (lower.startsWith('include:')) out.push({ kind: 'include', domain: normDomain(t.slice(8)), raw: term });
    else if (lower.startsWith('redirect=')) out.push({ kind: 'redirect', domain: normDomain(t.slice(9)), raw: term });
    else if (lower.startsWith('exists:')) out.push({ kind: 'exists', domain: normDomain(t.slice(7)), raw: term });
    else if (/^(a|mx|ptr)(:|\/|$)/i.test(t)) {
      const kind = lower.match(/^(a|mx|ptr)/)![1];
      const domain = t.includes(':') ? normDomain(t.slice(t.indexOf(':') + 1)) : null;
      out.push({ kind, domain, raw: term });
    }
  }
  return out;
}

export function findSpfRecords(txtRecords: string[]): string[] {
  return (txtRecords || [])
    .map((t) => String(t || '').replace(/"\s+"/g, '').replace(/^"|"$/g, '').trim())
    .filter((t) => /^v=spf1(\s|$)/i.test(t));
}

export function findSpfRecord(txtRecords: string[]): string | null {
  return findSpfRecords(txtRecords)[0] || null;
}

/** Count DNS-lookup mechanisms recursively. `lookupTxt` returns TXT records,
 *  [] for none, null for unknown/failed. Loops and runaway chains are capped.
 *  `rootDomain` seeds loop detection so include:<self> is a loop at once.
 *  Duplicate SPF records (invalid, RFC 7208) are counted per-record and the
 *  worst count wins, flagged unknown — never silently the first only. */
export async function countSpfLookups(
  record: string,
  lookupTxt: (domain: string) => Promise<string[] | null>,
  opts: {
    maxDepth?: number; hardCap?: number;
    rootDomain?: string; extraRecords?: string[];
  } = {},
): Promise<{
  count: number; overLimit: boolean; unknown: boolean;
  chain: { domain: string; mechanisms: number }[]; loops: string[];
}> {
  const maxDepth = opts.maxDepth ?? 10;
  const hardCap = opts.hardCap ?? 30;
  const chain: { domain: string; mechanisms: number }[] = [];
  const loops: string[] = [];
  let unknown = false;

  const walk = async (
    rec: string, domainLabel: string, depth: number, seen: Set<string>,
  ): Promise<number> => {
    const mechanisms = spfLookupMechanisms(rec);
    chain.push({ domain: domainLabel, mechanisms: mechanisms.length });
    let count = 0;
    for (const m of mechanisms) {
      if (count >= hardCap) break;
      count += 1;
      if ((m.kind === 'include' || m.kind === 'redirect') && m.domain) {
        if (seen.has(m.domain)) { if (!loops.includes(m.domain)) loops.push(m.domain); continue; }
        if (depth >= maxDepth) { unknown = true; continue; }
        const txt = await lookupTxt(m.domain);
        if (txt === null) { unknown = true; continue; }
        const nested = findSpfRecords(txt);
        if (nested.length === 0) { unknown = true; continue; }
        if (nested.length > 1) unknown = true; // duplicate SPF = permerror risk
        let worst = 0;
        for (const nestedRec of nested) {
          worst = Math.max(worst, await walk(
            nestedRec, m.domain, depth + 1, new Set([...seen, m.domain]),
          ));
        }
        count += worst;
      }
    }
    return Math.min(count, hardCap);
  };

  const records = [record, ...(opts.extraRecords || [])].filter(Boolean);
  if (records.length > 1) unknown = true;
  const root = opts.rootDomain?.trim().toLowerCase().replace(/\.$/, '');
  let count = 0;
  for (const rec of records) {
    count = Math.max(count, await walk(
      rec, root || '(this domain)', 0, new Set(root ? [root] : []),
    ));
  }
  return { count, overLimit: count > 10, unknown, chain, loops };
}

/* ---------------- Tag records (DMARC/BIMI/MTA-STS/TLS-RPT) ---------------- */
export function parseTagRecord(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of String(record || '').split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    const value = part.slice(eq + 1).trim();
    if (key && !(key in tags)) tags[key] = value;
  }
  return tags;
}

/* ---------------- Reverse DNS / FCrDNS ---------------- */
export function reverseDnsName(ip: string): string | null {
  const v = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(v)) {
    const parts = v.split('.');
    if (parts.some((p) => Number(p) > 255)) return null;
    return `${parts.reverse().join('.')}.in-addr.arpa`;
  }
  if (v.includes(':')) {
    let s = v.split('%')[0];
    if (s.includes('.')) {
      const last = s.lastIndexOf(':');
      const v4 = s.slice(last + 1).split('.').map(Number);
      if (v4.length !== 4 || v4.some((n) => Number.isNaN(n) || n > 255)) return null;
      s = `${s.slice(0, last)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
    }
    const [left, right] = s.split('::');
    const l = left ? left.split(':').filter(Boolean) : [];
    const r = right ? right.split(':').filter(Boolean) : [];
    if (right === undefined && l.length !== 8) return null;
    const groups = [...l, ...Array(Math.max(0, 8 - l.length - r.length)).fill('0'), ...r];
    if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
    const nibbles = groups.map((g) => g.padStart(4, '0')).join('');
    return `${nibbles.split('').reverse().join('.')}.ip6.arpa`;
  }
  return null;
}

export type FcrdnsVerdict = 'match' | 'mismatch' | 'no-ptr' | 'unknown';
export function fcrdnsVerdict(
  ip: string,
  ptrHosts: string[] | null,
  forwardIps: string[] | null,
  /** false = some forward lookup failed / was not checked. A match still
   *  proves FCrDNS; no match is then unknown, never mismatch. */
  forwardComplete = true,
): FcrdnsVerdict {
  if (ptrHosts === null) return 'unknown';
  if (ptrHosts.length === 0) return 'no-ptr';
  if (forwardIps === null) return 'unknown';
  const target = normalizeIpAddress(ip);
  if (forwardIps.some((f) => normalizeIpAddress(f) === target)) return 'match';
  return forwardComplete ? 'mismatch' : 'unknown';
}

/* ---------------- Last-domain restore (same session) ---------------- */
export const DNS_LAB_LAST_DOMAIN_KEY = 'checkhost_dns_lab_last_domain_v1';

/** Corrupt-safe parse of the stored last-tested domain. Accepts the plain
 *  string we write, plus a JSON string/object if storage was tampered with;
 *  anything that is not a valid domain returns ''. */
export function parseStoredDnsLabDomain(raw: string | null): string {
  if (!raw || typeof raw !== 'string') return '';
  let value = raw.trim().slice(0, 300);
  if (value.startsWith('{') || value.startsWith('"')) {
    try {
      const parsed = JSON.parse(value);
      value = typeof parsed === 'string' ? parsed
        : typeof parsed?.domain === 'string' ? parsed.domain : '';
    } catch { return ''; }
  }
  const { clean, isDomain } = sanitizeInput(value);
  return isDomain ? clean : '';
}

export interface DnsLabInitial {
  value: string;
  source: 'explicit' | 'stored' | 'fallback' | 'none';
  autoRun: boolean;
}

/** Which domain the lab opens with. An explicit ?domain= always wins (even
 *  an invalid one — never silently swap in a different domain's results);
 *  otherwise the last domain tested this session is restored, then the
 *  dashboard fallback. */
export function resolveDnsLabInitial(input: {
  explicit?: string | null;
  stored?: string | null;
  fallback?: string | null;
}): DnsLabInitial {
  const explicit = String(input.explicit || '').trim();
  if (explicit) {
    const { clean, isDomain, isIP } = sanitizeInput(explicit);
    return (isDomain || isIP)
      ? { value: clean, source: 'explicit', autoRun: true }
      : { value: explicit.slice(0, 253), source: 'explicit', autoRun: false };
  }
  const stored = parseStoredDnsLabDomain(input.stored ?? null);
  if (stored) return { value: stored, source: 'stored', autoRun: true };
  const fb = sanitizeInput(String(input.fallback || ''));
  if (fb.isDomain || fb.isIP) return { value: fb.clean, source: 'fallback', autoRun: true };
  return { value: '', source: 'none', autoRun: false };
}
