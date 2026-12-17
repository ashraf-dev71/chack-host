/* DNS Lab pure logic — no fetching here, everything unit-testable.
   Honesty rules: unknown never counts as pass; a takeover "risk" is never
   a definite verdict; DNSSEC "validated" needs AD flag + DS/DNSKEY. */
import { normalizeIpAddress, normalizeAnswerSet, sanitizeInput } from './proLogic.ts';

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

export interface DohAnswer { name: string; type: number; ttl: number; data: string }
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
  if (type === 'TXT') return d.replace(/"\s+"/g, '').replace(/^"|"$/g, '');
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
      ttl: typeof a.TTL === 'number' && Number.isFinite(a.TTL) ? a.TTL : 0,
      data: cleanData(type, a.data),
    }));
  const answers = code ? all.filter((a) => a.type === code) : [];
  const rcode = data.Status;
  let status: DohStatus;
  let error: string | undefined;
  if (rcode === 3) status = 'nxdomain';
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
export function ttlRemaining(ttl: number, fetchedAt: number, now = Date.now()): number {
  if (!Number.isFinite(ttl) || ttl <= 0) return 0;
  return Math.max(0, Math.round(ttl - (now - fetchedAt) / 1000));
}

export function formatTtl(seconds: number): string {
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
  ttls: number[] | null;           // TTLs of A/NS answers
  ipv6Present: boolean | null;
  dnssec: 'validated' | 'signed' | 'not-signed' | 'unknown';
  caaPresent: boolean | null;
  spfStatus: CheckStatus;
  dmarcStatus: CheckStatus;
  wwwStatus: CheckStatus;
  wildcard: boolean | null;        // true = wildcard ON (warn)
}

export function dnsHealthScore(input: HealthInput): {
  score: number | null; earned: number; available: number;
  unknownCount: number; checks: HealthCheck[];
} {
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

  if (!input.ttls || input.ttls.length === 0) {
    add('ttl', 'TTL sanity', 10, 'unknown', 'No TTL data to judge.');
  } else {
    const bad = input.ttls.filter((t) => t < 60 || t > 86400);
    if (bad.length === 0) add('ttl', 'TTL sanity', 10, 'pass', 'TTLs within 60s–24h.');
    else add('ttl', 'TTL sanity', 10, 'warn',
      `Some TTLs outside 60s–24h (${bad.map(formatTtl).join(', ')}). Very low TTL = more queries; very high = slow changes.`);
  }

  if (input.ipv6Present === null) add('ipv6', 'IPv6 (AAAA)', 10, 'unknown', 'AAAA lookup failed — unknown.');
  else add('ipv6', 'IPv6 (AAAA)', 10, input.ipv6Present ? 'pass' : 'warn',
    input.ipv6Present ? 'AAAA record present.' : 'No AAAA record — IPv6 visitors use IPv4.');

  if (input.dnssec === 'validated') add('dnssec', 'DNSSEC', 15, 'pass', 'Signed and validated (AD flag set).');
  else if (input.dnssec === 'signed') add('dnssec', 'DNSSEC', 15, 'warn', 'DS/DNSKEY present but resolver did not validate (no AD flag).');
  else if (input.dnssec === 'not-signed') add('dnssec', 'DNSSEC', 15, 'fail', 'Not signed (no DS/DNSKEY).');
  else add('dnssec', 'DNSSEC', 15, 'unknown', 'DNSSEC lookup failed — unknown.');

  if (input.caaPresent === null) add('caa', 'CAA record', 10, 'unknown', 'CAA lookup failed — unknown.');
  else add('caa', 'CAA record', 10, input.caaPresent ? 'pass' : 'warn',
    input.caaPresent ? 'CAA restricts who may issue certificates.' : 'No CAA — any CA may issue certificates.');

  add('spf', 'SPF', 10, input.spfStatus,
    input.spfStatus === 'pass' ? 'SPF present and strict.'
      : input.spfStatus === 'warn' ? 'SPF present but weak/invalid.'
      : input.spfStatus === 'fail' ? 'No SPF record.' : 'SPF status unknown.');
  add('dmarc', 'DMARC', 10, input.dmarcStatus,
    input.dmarcStatus === 'pass' ? 'DMARC enforcing (quarantine/reject).'
      : input.dmarcStatus === 'warn' ? 'DMARC monitoring only or invalid.'
      : input.dmarcStatus === 'fail' ? 'No DMARC record.' : 'DMARC status unknown.');
  add('www', 'www consistency', 5, input.wwwStatus,
    input.wwwStatus === 'pass' ? 'www resolves consistently with root.'
      : input.wwwStatus === 'warn' ? 'www missing or answers differ from root (CDN may legitimately differ).'
      : input.wwwStatus === 'fail' ? 'www does not resolve.' : 'www status unknown.');

  if (input.wildcard === null) add('wildcard', 'Wildcard DNS', 5, 'unknown', 'Wildcard probe failed — unknown.');
  else add('wildcard', 'Wildcard DNS', 5, input.wildcard ? 'warn' : 'pass',
    input.wildcard
      ? 'Wildcard ON — every random subdomain resolves. Convenient, but hides typos and can mask dangling hosts.'
      : 'No wildcard — random subdomains do not resolve.');

  const known = checks.filter((c) => c.status !== 'unknown');
  const earned = known.reduce((a, c) => a + c.points, 0);
  const available = known.reduce((a, c) => a + c.max, 0);
  return {
    score: available === 0 ? null : Math.round((earned / available) * 100),
    earned, available,
    unknownCount: checks.length - known.length,
    checks,
  };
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
    if (lower.startsWith('include:')) out.push({ kind: 'include', domain: t.slice(8).split('/')[0].toLowerCase(), raw: term });
    else if (lower.startsWith('redirect=')) out.push({ kind: 'redirect', domain: t.slice(9).split('/')[0].toLowerCase(), raw: term });
    else if (lower.startsWith('exists:')) out.push({ kind: 'exists', domain: t.slice(7).split('/')[0].toLowerCase(), raw: term });
    else if (/^(a|mx|ptr)(:|\/|$)/i.test(t)) {
      const kind = lower.match(/^(a|mx|ptr)/)![1];
      const domain = t.includes(':') ? t.slice(t.indexOf(':') + 1).split('/')[0].toLowerCase() : null;
      out.push({ kind, domain, raw: term });
    }
  }
  return out;
}

export function findSpfRecord(txtRecords: string[]): string | null {
  const found = (txtRecords || [])
    .map((t) => String(t || '').replace(/"\s+"/g, '').replace(/^"|"$/g, '').trim())
    .filter((t) => /^v=spf1(\s|$)/i.test(t));
  return found.length === 1 ? found[0] : found[0] || null;
}

/** Count DNS-lookup mechanisms recursively. `lookupTxt` returns TXT records,
 *  [] for none, null for unknown/failed. Loops and runaway chains are capped. */
export async function countSpfLookups(
  record: string,
  lookupTxt: (domain: string) => Promise<string[] | null>,
  opts: { maxDepth?: number; hardCap?: number } = {},
): Promise<{
  count: number; overLimit: boolean; unknown: boolean;
  chain: { domain: string; mechanisms: number }[]; loops: string[];
}> {
  const maxDepth = opts.maxDepth ?? 10;
  const hardCap = opts.hardCap ?? 30;
  const chain: { domain: string; mechanisms: number }[] = [];
  const loops: string[] = [];
  let unknown = false;
  let count = 0;

  const walk = async (rec: string, domainLabel: string, depth: number, seen: Set<string>): Promise<void> => {
    const mechanisms = spfLookupMechanisms(rec);
    chain.push({ domain: domainLabel, mechanisms: mechanisms.length });
    for (const m of mechanisms) {
      if (count >= hardCap) return;
      count += 1;
      if ((m.kind === 'include' || m.kind === 'redirect') && m.domain) {
        if (seen.has(m.domain)) { loops.push(m.domain); continue; }
        if (depth >= maxDepth) { unknown = true; continue; }
        const txt = await lookupTxt(m.domain);
        if (txt === null) { unknown = true; continue; }
        const nested = findSpfRecord(txt);
        if (!nested) { unknown = true; continue; }
        await walk(nested, m.domain, depth + 1, new Set([...seen, m.domain]));
      }
    }
  };

  await walk(record, '(this domain)', 0, new Set());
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

/* ---------------- www consistency ---------------- */
export function wwwConsistency(input: {
  rootA: string[] | null; wwwA: string[] | null; wwwCname: string[] | null;
  domain: string;
}): CheckStatus {
  const { rootA, wwwA, wwwCname, domain } = input;
  if (wwwA === null && wwwCname === null) return 'unknown';
  const cnameToRoot = (wwwCname || []).some(
    (c) => c.toLowerCase().replace(/\.$/, '') === domain.toLowerCase().replace(/\.$/, ''),
  );
  if (cnameToRoot) return 'pass';
  if ((wwwA || []).length === 0 && (wwwCname || []).length === 0) return 'fail';
  if (rootA === null) return 'unknown';
  if (rootA.length === 0) return 'warn';
  return normalizeAnswerSet(rootA) === normalizeAnswerSet(wwwA || []) ? 'pass' : 'warn';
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
): FcrdnsVerdict {
  if (ptrHosts === null) return 'unknown';
  if (ptrHosts.length === 0) return 'no-ptr';
  if (forwardIps === null) return 'unknown';
  const target = normalizeIpAddress(ip);
  return forwardIps.some((f) => normalizeIpAddress(f) === target) ? 'match' : 'mismatch';
}

/* ---------------- Speed race math ---------------- */
export function median(values: number[]): number | null {
  const clean = values.filter((v) => Number.isFinite(v) && v >= 0).sort((a, b) => a - b);
  if (!clean.length) return null;
  const mid = Math.floor(clean.length / 2);
  return clean.length % 2 ? clean[mid] : (clean[mid - 1] + clean[mid]) / 2;
}

export interface SpeedEntry {
  resolver: string; samples: number[]; errors: number; medianMs: number | null;
}
export function rankSpeed(entries: SpeedEntry[]): SpeedEntry[] {
  return [...entries].sort((a, b) => {
    if (a.medianMs === null && b.medianMs === null) return 0;
    if (a.medianMs === null) return 1;
    if (b.medianMs === null) return -1;
    return a.medianMs - b.medianMs;
  });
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

/* ---------------- Snapshots ---------------- */
export const SNAPSHOT_KEY = 'checkhost_dns_snapshots_v1';
export interface DnsSnapshot {
  domain: string; at: number;
  records: Record<string, string[]>;
}
export function makeSnapshot(
  domain: string,
  records: Record<string, string[]>,
  at = Date.now(),
): DnsSnapshot {
  const clean: Record<string, string[]> = {};
  for (const [type, values] of Object.entries(records || {})) {
    const vals = [...new Set((values || []).map((v) => String(v).trim()).filter(Boolean))].sort();
    if (vals.length) clean[type.toUpperCase()] = vals.slice(0, 100);
  }
  return { domain: domain.toLowerCase(), at, records: clean };
}

/** Corrupt-storage safe snapshot parsing. */
export function parseSnapshots(raw: string | null): DnsSnapshot[] {
  if (!raw) return [];
  try {
    const data = JSON.parse(raw);
    if (!Array.isArray(data)) return [];
    return data
      .filter((s: any) => s && typeof s.domain === 'string' && s.domain.trim() &&
        typeof s.at === 'number' && s.records && typeof s.records === 'object')
      .map((s: any) => makeSnapshot(s.domain, s.records, s.at))
      .slice(0, 20);
  } catch {
    return [];
  }
}

export interface SnapshotDiffRow {
  type: string; added: string[]; removed: string[];
}
export function diffSnapshots(older: DnsSnapshot, newer: DnsSnapshot): {
  rows: SnapshotDiffRow[]; changedTypes: number; identical: boolean;
} {
  const types = [...new Set([...Object.keys(older.records), ...Object.keys(newer.records)])].sort();
  const rows: SnapshotDiffRow[] = [];
  for (const type of types) {
    const before = new Set((older.records[type] || []).map((v) => normalizeAnswerSet([v])));
    const after = new Set((newer.records[type] || []).map((v) => normalizeAnswerSet([v])));
    const added = (newer.records[type] || []).filter((v) => !before.has(normalizeAnswerSet([v])));
    const removed = (older.records[type] || []).filter((v) => !after.has(normalizeAnswerSet([v])));
    if (added.length || removed.length) rows.push({ type, added, removed });
  }
  return { rows, changedTypes: rows.length, identical: rows.length === 0 };
}

/* ---------------- Custom resolver ---------------- */
export function validateCustomResolver(raw: string): { ok: true; url: string } | { ok: false; error: string } {
  const value = String(raw || '').trim();
  if (!value) return { ok: false, error: 'Enter a DoH JSON endpoint URL.' };
  let url: URL;
  try { url = new URL(value); } catch { return { ok: false, error: 'That is not a valid URL.' }; }
  if (url.protocol !== 'https:') {
    return { ok: false, error: 'Endpoint must use https:// (browsers block http from this page).' };
  }
  if (url.username || url.password) {
    return { ok: false, error: 'Remove credentials from the URL — never paste secrets here.' };
  }
  return { ok: true, url: url.toString() };
}

export function customResolverUrl(base: string, name: string, type: string): string {
  const url = new URL(base);
  url.searchParams.set('name', name);
  url.searchParams.set('type', type);
  return url.toString();
}
