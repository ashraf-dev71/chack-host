import type {
  CaaRecord,
  DnsSecurityItem,
  RdapInfo,
  SoaRecord,
  SrvRecord,
  SslInfo,
} from '../types';

/** Whole days from `now` until `dateIso` (negative when in the past). */
export function daysUntil(dateIso: string, now: Date = new Date()): number | null {
  const t = Date.parse(dateIso);
  if (Number.isNaN(t)) return null;
  return Math.trunc((t - now.getTime()) / 86_400_000);
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function asStringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0).map((item) => item.trim())
    : [];
}

function hasRole(entity: any, role: string): boolean {
  return Array.isArray(entity?.roles) && entity.roles.includes(role);
}

function vcardValue(entity: any, field: string): string | undefined {
  const arr = entity?.vcardArray?.[1];
  if (!Array.isArray(arr)) return undefined;
  for (const item of arr) {
    if (Array.isArray(item) && item[0] === field && typeof item[3] === 'string') {
      return item[3];
    }
  }
  return undefined;
}

function eventDate(events: any, action: string): string | undefined {
  if (!Array.isArray(events)) return undefined;
  const found = events.find((e: any) => e?.eventAction === action);
  return typeof found?.eventDate === 'string' ? found.eventDate : undefined;
}

export function parseRdapDomain(data: any, query: string, now: Date = new Date()): RdapInfo {
  const entities = Array.isArray(data?.entities) ? data.entities : [];
  const registrarEntity = entities.find((e: any) => hasRole(e, 'registrar'));
  const expiresAt = eventDate(data?.events, 'expiration');
  return {
    kind: 'domain',
    query,
    handle: asString(data?.handle),
    name: (asString(data?.ldhName) || query).toLowerCase(),
    registrar:
      vcardValue(registrarEntity, 'fn') ||
      (asString(registrarEntity?.handle) ? `Registrar IANA ID ${asString(registrarEntity?.handle)}` : undefined),
    registeredAt: eventDate(data?.events, 'registration'),
    expiresAt,
    lastChangedAt: eventDate(data?.events, 'last changed'),
    daysToExpiry: expiresAt ? daysUntil(expiresAt, now) : null,
    status: asStringArray(data?.status),
    nameservers: Array.isArray(data?.nameservers)
      ? data.nameservers.map((n: any) => (asString(n?.ldhName) || '').toLowerCase()).filter(Boolean)
      : [],
    dnssec:
      typeof data?.secureDNS?.delegationSigned === 'boolean'
        ? data.secureDNS.delegationSigned
        : null,
    source: 'RDAP via rdap.org',
  };
}

export function parseRdapIp(data: any, query: string): RdapInfo {
  const entities = Array.isArray(data?.entities) ? data.entities : [];
  const registrant = entities.find((e: any) => hasRole(e, 'registrant'));
  const range =
    asString(data?.startAddress) && asString(data?.endAddress)
      ? `${asString(data.startAddress)} – ${asString(data.endAddress)}`
      : undefined;
  return {
    kind: 'ip',
    query,
    handle: asString(data?.handle),
    name: asString(data?.name),
    registrantOrg: vcardValue(registrant, 'fn') || asString(registrant?.handle),
    country: asString(data?.country),
    registeredAt: eventDate(data?.events, 'registration'),
    lastChangedAt: eventDate(data?.events, 'last changed'),
    status: asStringArray(data?.status),
    nameservers: [],
    dnssec: null,
    networkRange: range,
    source: 'RDAP via rdap.org',
  };
}

/** True when a cert's SAN list covers `domain` exactly or via a parent wildcard.
 *  CT searches with include_subdomains also return certs that only cover a
 *  subdomain (e.g. mail.example.com) — those must not be shown as the
 *  certificate for example.com itself. Certs with no SAN list are kept
 *  (some CT entries omit names) only when nothing better exists is handled
 *  by the caller fallback; here an empty list does not prove coverage. */
export function certCoversDomain(dnsNames: string[], domain: string): boolean {
  const host = domain.toLowerCase().replace(/\.$/, '');
  return (dnsNames || []).some((raw) => {
    const name = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
    if (name === host) return true;
    if (name.startsWith('*.')) {
      const parent = name.slice(2);
      // *.example.com covers www.example.com but not example.com or a.b.example.com
      return host.endsWith(`.${parent}`) && host.slice(0, -(parent.length + 1)).split('.').length === 1;
    }
    return false;
  });
}

export interface CertSpotterIssuance {
  dns_names?: string[];
  issuer?: { friendly_name?: string; name?: string };
  not_before?: string;
  not_after?: string;
  revoked?: boolean;
}

function sslState(notBefore: string, notAfter: string, now: Date): SslInfo['state'] {
  const start = Date.parse(notBefore);
  const end = Date.parse(notAfter);
  if (!Number.isNaN(start) && now.getTime() < start) return 'not-yet-valid';
  if (!Number.isNaN(end) && now.getTime() > end) return 'expired';
  const days = daysUntil(notAfter, now);
  if (days !== null && days <= 30) return 'expiring-soon';
  return 'valid';
}

/** Pick the most relevant certificate: currently-valid first, latest expiry wins. */
export function selectSslCert(
  issuances: CertSpotterIssuance[],
  domain: string,
  now: Date = new Date(),
  source = 'Cert Spotter (certificate-transparency logs)',
): SslInfo | null {
  const dated = (issuances || []).filter(
    (c) =>
      c && typeof c.not_before === 'string' && typeof c.not_after === 'string' && !c.revoked &&
      !Number.isNaN(Date.parse(c.not_before)) && !Number.isNaN(Date.parse(c.not_after)),
  );
  const covering = dated.filter((c) =>
    certCoversDomain(Array.isArray(c.dns_names) ? c.dns_names : [], domain),
  );
  // Some CT entries omit SANs. They are weaker evidence than a covering cert,
  // but better than falsely reporting no certificate. A non-empty SAN list
  // that only covers another host is still rejected.
  const unknownCoverage = dated.filter(
    (c) => !Array.isArray(c.dns_names) || c.dns_names.filter((n) => typeof n === 'string' && n.trim()).length === 0,
  );
  const usable = covering.length > 0 ? covering : unknownCoverage;
  if (usable.length === 0) return null;
  const scored = usable.map((c) => {
    const state = sslState(c.not_before!, c.not_after!, now);
    const rank = state === 'valid' || state === 'expiring-soon' ? 2 : state === 'not-yet-valid' ? 1 : 0;
    return { c, state, rank, end: Date.parse(c.not_after!) || 0 };
  });
  scored.sort((a, b) => b.rank - a.rank || b.end - a.end);
  const best = scored[0];
  return {
    domain,
    issuer: asString(best.c.issuer?.friendly_name) || asString(best.c.issuer?.name) || 'Unknown issuer',
    notBefore: best.c.not_before!,
    notAfter: best.c.not_after!,
    daysRemaining: daysUntil(best.c.not_after!, now) ?? 0,
    state: best.state,
    dnsNames: asStringArray(best.c.dns_names),
    revoked: false,
    source,
  };
}

export interface CrtShEntry {
  issuer_name?: string;
  name_value?: string;
  common_name?: string;
  not_before?: string;
  not_after?: string;
}

export function selectCrtShCert(
  entries: CrtShEntry[],
  domain: string,
  now: Date = new Date(),
): SslInfo | null {
  const normalizeDate = (value: unknown): string | undefined => {
    if (typeof value !== 'string' || !value.trim()) return undefined;
    const normalized = value.trim().replace(' ', 'T');
    return /(?:Z|[+-]\d{2}:?\d{2})$/i.test(normalized) ? normalized : `${normalized}Z`;
  };
  const mapped: CertSpotterIssuance[] = (entries || []).filter(Boolean).map((e) => ({
    dns_names: (asString(e.name_value) || asString(e.common_name) || '')
      .split('\n')
      .map((name) => name.trim())
      .filter(Boolean),
    issuer: { name: asString(e.issuer_name) },
    not_before: normalizeDate(e.not_before),
    not_after: normalizeDate(e.not_after),
  }));
  return selectSslCert(mapped, domain, now, 'crt.sh (certificate-transparency logs)');
}

export function parseSoaRecord(raw: string): SoaRecord {
  const parts = String(raw || '').trim().split(/\s+/);
  const num = (v?: string) => {
    const n = Number(v);
    return Number.isFinite(n) ? n : undefined;
  };
  return {
    mname: (parts[0] || '').replace(/\.$/, ''),
    rname: (parts[1] || '').replace(/\.$/, ''),
    serial: num(parts[2]),
    refresh: num(parts[3]),
    retry: num(parts[4]),
    expire: num(parts[5]),
    minimum: num(parts[6]),
    raw,
  };
}

export function parseSrvRecord(raw: string): SrvRecord {
  const parts = String(raw || '').trim().split(/\s+/);
  const num = (v?: string) => {
    const n = Number(v);
    return Number.isFinite(n) ? n : undefined;
  };
  return {
    priority: num(parts[0]),
    weight: num(parts[1]),
    port: num(parts[2]),
    target: (parts[3] || '').replace(/\.$/, ''),
    raw,
  };
}

export function parseCaaRecord(raw: string): CaaRecord {
  const m = String(raw || '').trim().match(/^(\d+)\s+(\S+)\s+"?([^"]*)"?$/);
  if (!m) return { tag: '', value: String(raw || ''), raw };
  return { flags: Number(m[1]), tag: m[2], value: m[3], raw };
}

function cleanTxt(txt: string): string {
  return String(txt || '').replace(/"\s+"/g, '').replace(/^"|"$/g, '').trim();
}

export function parseSpf(txtRecords: string[]): DnsSecurityItem {
  const records = (txtRecords || []).map(cleanTxt).filter((t) => /^v=spf1(\s|$)/i.test(t));
  if (records.length === 0) {
    return { status: 'missing', detail: 'No SPF record (v=spf1) found in TXT records.', detailKey: 'spf-missing' };
  }
  if (records.length > 1) {
    return {
      status: 'warn',
      record: records.join(' | '),
      detail: `${records.length} SPF records found — only one is allowed, receivers may reject.`,
      detailKey: 'spf-duplicate',
      detailValue: String(records.length),
    };
  }
  const record = records[0];
  const terms = record.split(/\s+/).filter(Boolean);
  const allTerms = terms.filter((term) => /^[+\-~?]?all$/i.test(term));
  if (allTerms.length > 1) {
    return { status: 'warn', record, detail: 'SPF contains multiple "all" mechanisms — the record is invalid.', detailKey: 'spf-multiple-all' };
  }
  if (allTerms.length === 1 && terms[terms.length - 1].toLowerCase() !== allTerms[0].toLowerCase()) {
    return { status: 'warn', record, detail: 'SPF "all" mechanism is not the final term — receivers may ignore the rest.', detailKey: 'spf-all-not-last' };
  }
  const all = allTerms[0]?.match(/^([+\-~?])?all$/i);
  if (!all) {
    return { status: 'warn', record, detail: 'SPF present but no "all" mechanism at the end.', detailKey: 'spf-no-all' };
  }
  const qualifier = all[1] || '+';
  if (qualifier === '+') {
    return { status: 'warn', record, detail: 'SPF ends with +all — any server may send as this domain.', detailKey: 'spf-plus-all' };
  }
  if (qualifier === '?') {
    return { status: 'warn', record, detail: 'SPF ends with ?all (neutral) — it does not tell receivers to reject forged mail.', detailKey: 'spf-neutral-all' };
  }
  return {
    status: 'pass',
    record,
    detail: `SPF present, ends with ${qualifier}all.`,
    detailKey: 'spf-pass',
    detailValue: `${qualifier}all`,
  };
}

export function parseDmarc(txtRecords: string[]): DnsSecurityItem {
  const records = (txtRecords || []).map(cleanTxt).filter((t) => /^v=DMARC1(\s|;|$)/i.test(t));
  if (records.length === 0) {
    return { status: 'missing', detail: 'No DMARC record found at _dmarc.', detailKey: 'dmarc-missing' };
  }
  if (records.length > 1) {
    return {
      status: 'warn',
      record: records.join(' | '),
      detail: `${records.length} DMARC records found — only one is allowed, receivers may ignore all of them.`,
      detailKey: 'dmarc-duplicate',
      detailValue: String(records.length),
    };
  }
  const record = records[0];
  const policies = [...record.matchAll(/(?:^|;)\s*p=([^;\s]+)/gi)].map((m) => m[1].toLowerCase());
  if (policies.length === 0) {
    return { status: 'warn', record, detail: 'DMARC present but no p= policy tag.', detailKey: 'dmarc-no-policy' };
  }
  if (policies.length > 1) {
    return { status: 'warn', record, detail: 'DMARC contains multiple p= policy tags — the record is invalid.', detailKey: 'dmarc-multiple-policy' };
  }
  const policy = policies[0];
  if (!['none', 'quarantine', 'reject'].includes(policy)) {
    return { status: 'warn', record, detail: `DMARC policy p=${policy} is not valid (use none, quarantine or reject).`, detailKey: 'dmarc-invalid-policy', detailValue: policy };
  }
  if (policy === 'none') {
    return {
      status: 'warn',
      record,
      detail: 'DMARC policy is p=none (monitoring only, no enforcement).',
      detailKey: 'dmarc-none',
    };
  }
  return { status: 'pass', record, detail: `DMARC present with p=${policy} policy.`, detailKey: 'dmarc-pass', detailValue: policy };
}

export function parseDkimRecord(txtRecords: string[]): string | null {
  for (const raw of txtRecords || []) {
    const t = cleanTxt(raw);
    // A DKIM record with an empty p= tag is a revoked key — not a pass.
    const key = t.match(/(?:^|;)\s*p=([^;\s]*)/i)?.[1] || '';
    if (key.replace(/[^A-Za-z0-9+/=]/g, '').length >= 20) return t;
  }
  return null;
}

export function parseShareQuery(search: string): string {
  try {
    const params = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search);
    return (params.get('q') || '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 253);
  } catch {
    return '';
  }
}

export function buildShareUrl(baseUrl: string, query: string): string {
  const url = new URL(baseUrl);
  if (query.trim()) url.searchParams.set('q', query.trim());
  else url.searchParams.delete('q');
  return url.toString();
}

/* ---------- DNS propagation ---------- */
export interface PropagationResult {
  resolver: string;
  answers: string[] | null; // null = resolver error
  error?: string;
}

export function normalizeIpAddress(value: string): string {
  const v = String(value || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const mapped = v.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return mapped[1];
  if (!v.includes(':') || !isValidIpv6(v)) return v;
  let expanded = v;
  const last = expanded.split(':').pop() || '';
  if (last.includes('.')) {
    const octets = last.split('.').map(Number);
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    expanded = `${expanded.slice(0, expanded.length - last.length)}${hi}:${lo}`;
  }
  const [leftRaw, rightRaw] = expanded.split('::');
  const left = leftRaw ? leftRaw.split(':').filter(Boolean) : [];
  const right = rightRaw ? rightRaw.split(':').filter(Boolean) : [];
  const groups = expanded.includes('::')
    ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right]
    : left;
  const nums = groups.map((g) => parseInt(g, 16));
  if (nums.length === 8 && nums.slice(0, 5).every((n) => n === 0) && nums[5] === 0xffff) {
    return `${nums[6] >> 8}.${nums[6] & 255}.${nums[7] >> 8}.${nums[7] & 255}`;
  }
  // RFC 5952-ish compression of the longest zero run (at least two groups).
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < nums.length;) {
    if (nums[i] !== 0) { i++; continue; }
    let j = i;
    while (j < nums.length && nums[j] === 0) j++;
    if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  const hex = nums.map((n) => n.toString(16));
  if (bestLen < 2) return hex.join(':');
  const before = hex.slice(0, bestStart).join(':');
  const after = hex.slice(bestStart + bestLen).join(':');
  return `${before}::${after}`;
}

export function normalizeAnswerSet(answers: string[]): string {
  return [
    ...new Set(
      answers.map((raw) => {
        const cleaned = String(raw || '').trim().replace(/"\s+"/g, '').replace(/^"|"$/g, '').replace(/\s+/g, ' ');
        const mx = cleaned.match(/^(\d+)\s+(\S+)$/);
        if (mx) return `${mx[1]} ${mx[2].toLowerCase().replace(/\.$/, '')}`;
        if (/^[0-9a-f:.]+$/i.test(cleaned) && (cleaned.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(cleaned))) {
          return normalizeIpAddress(cleaned);
        }
        // Hostnames are case-insensitive; TXT payloads are not, so only
        // lowercase a single hostname-like token.
        if (/^[a-z0-9_.-]+$/i.test(cleaned)) return cleaned.toLowerCase().replace(/\.$/, '');
        return cleaned;
      }),
    ),
  ].sort().join('|');
}

export interface PropagationSummary {
  /** Largest answer-group share of responders (0-100). Only call this
   *  "agreement" when hasMajority is true — a 25% largest group among four
   *  different anycast answers is not "25% agree". */
  percent: number;
  majority: string[];
  matches: boolean[];
  responded: number;
  tied: boolean;
  largestCount: number;
  distinctCount: number;
  hasRecords: boolean;
  /** True only when one answer group holds >50% of responders. */
  hasMajority: boolean;
}

export function propagationSummary(results: PropagationResult[]): PropagationSummary {
  const counts = new Map<string, number>();
  for (const r of results) {
    if (r.answers === null) continue;
    const key = normalizeAnswerSet(r.answers);
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  let majorityKey = '';
  let majorityCount = 0;
  let tied = false;
  for (const [key, count] of counts) {
    if (count > majorityCount) {
      majorityKey = key;
      majorityCount = count;
      tied = false;
    } else if (count === majorityCount && key !== majorityKey) {
      tied = true;
    }
  }
  const responded = results.filter((r) => r.answers !== null).length;
  // All-empty answers mean "record not found anywhere", not 100% propagated.
  const hasRecords = majorityKey !== '';
  // A plurality (e.g. 2 of 4, or four different anycast answers at 1 each)
  // is not a majority and must never be presented as agreement.
  const hasMajority = hasRecords && majorityCount * 2 > responded;
  return {
    percent: responded === 0 || !hasRecords ? 0 : Math.round((majorityCount / responded) * 100),
    majority: hasMajority ? majorityKey.split('|') : [],
    matches: results.map(
      (r) => hasMajority && r.answers !== null && normalizeAnswerSet(r.answers) === majorityKey,
    ),
    responded,
    tied: tied && hasRecords,
    largestCount: hasRecords ? majorityCount : 0,
    distinctCount: hasRecords ? counts.size : 0,
    hasRecords,
    hasMajority,
  };
}

/** Honest one-line propagation verdict. Never says "% agree" without a
 *  real majority; the largest-group share is labelled as exactly that. */
export function propagationHeadline(
  s: PropagationSummary,
  lang: 'en' | 'bn' = 'en',
): string {
  if (s.responded === 0) {
    return lang === 'bn' ? 'কোনো রিজলভার সাড়া দেয়নি' : 'No resolvers responded';
  }
  if (!s.hasRecords) {
    return lang === 'bn'
      ? `কোনো রিজলভারেই রেকর্ড পাওয়া যায়নি (${s.responded}টি সাড়া দিয়েছে)`
      : `No records found by any resolver (${s.responded} responded)`;
  }
  if (s.hasMajority) {
    if (s.percent === 100) {
      return lang === 'bn'
        ? `সব রিজলভার একমত (${s.responded}/${s.responded})`
        : `All resolvers agree (${s.responded}/${s.responded})`;
    }
    return lang === 'bn'
      ? `${s.percent}% রিজলভার একমত (${s.largestCount}/${s.responded})`
      : `${s.percent}% of resolvers agree (${s.largestCount}/${s.responded})`;
  }
  return lang === 'bn'
    ? `সংখ্যাগরিষ্ঠ উত্তর নেই — উত্তরগুলো আলাদা (সবচেয়ে বড় দল ${s.largestCount}/${s.responded}, ${s.percent}% অংশ; anycast/CDN-এ এটা স্বাভাবিক হতে পারে)`
    : `No majority — answers differ (largest group ${s.largestCount}/${s.responded}, ${s.percent}% share; often normal for anycast/CDN)`;
}

/* ---------- Subdomains from CT logs ---------- */
export function extractSubdomains(names: string[], domain: string): string[] {
  const root = domain.toLowerCase().replace(/\.$/, '');
  const found = new Set<string>();
  for (const raw of names || []) {
    const name = String(raw || '').trim().toLowerCase().replace(/\.$/, '').replace(/^\*\./, '');
    if (!name || name === root) continue;
    if (name.length > 253 || name.split('.').some((label) => label.length > 63)) continue;
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(name)) continue;
    if (name.endsWith(`.${root}`)) found.add(name);
  }
  return [...found].sort();
}

/* ---------- Email deliverability score (heuristic) ----------
   Weights: MX 20, SPF 25 (-all full, ~all 18, ?all 10, +all 5),
   DMARC 25 (reject 25, quarantine 20, none 10), DKIM 20, PTR 10.
   If PTR is unknown it is excluded and the score is scaled to 100. */
export interface EmailScoreItem {
  label: string;
  points: number;
  max: number;
  fix?: string;
}

export function emailScore(input: {
  mxCount: number;
  spfRecord?: string;
  spfKnown?: boolean;
  dmarcRecord?: string;
  dmarcKnown?: boolean;
  dkimFound: boolean | null;
  ptrOk?: boolean | null;
  lang?: 'en' | 'bn';
}): { score: number; items: EmailScoreItem[] } {
  const bn = input.lang === 'bn';
  const L = (en: string, bnText: string) => (bn ? bnText : en);
  const items: EmailScoreItem[] = [];

  items.push({
    label: L('MX records', 'MX রেকর্ড'),
    points: input.mxCount > 0 ? 20 : 0,
    max: 20,
    fix: input.mxCount > 0 ? undefined : L('Add MX records so the domain can receive mail.', 'ডোমেইন যাতে মেইল পেতে পারে, MX রেকর্ড যোগ করুন।'),
  });

  if (input.spfKnown !== false) {
    let spfPoints = 0;
    let spfFix: string | undefined = L('Add an SPF TXT record (v=spf1 ... -all).', 'SPF TXT রেকর্ড যোগ করুন (v=spf1 ... -all)।');
    if (input.spfRecord) {
      const parsed = parseSpf(input.spfRecord.split(' | '));
      const qualifier = input.spfRecord.match(/(?:^|\s)([+\-~?])?all(?:\s|$)/i)?.[1] || '+';
      if (parsed.status === 'pass' && qualifier === '-') { spfPoints = 25; spfFix = undefined; }
      else if (parsed.status === 'pass' && qualifier === '~') { spfPoints = 18; spfFix = L('SPF uses ~all (softfail); move to -all when senders are confirmed.', 'SPF-এ ~all (সফটফেইল) আছে; প্রেরক নিশ্চিত হলে -all করুন।'); }
      else if (qualifier === '?') { spfPoints = 10; spfFix = L('SPF uses ?all (neutral); use -all or ~all.', 'SPF-এ ?all (নিরপেক্ষ) আছে; -all বা ~all ব্যবহার করুন।'); }
      else if (qualifier === '+') { spfPoints = 5; spfFix = L('SPF +all lets anyone send as you — remove it.', 'SPF +all থাকলে যে কেউ আপনার নামে মেইল পাঠাতে পারে — সরিয়ে ফেলুন।'); }
      else { spfPoints = 5; spfFix = L('SPF record is invalid or incomplete; keep one record ending in -all.', 'SPF রেকর্ডটি অবৈধ বা অসম্পূর্ণ; -all দিয়ে শেষ হওয়া একটি রেকর্ড রাখুন।'); }
      if (parsed.detailKey === 'spf-duplicate' || parsed.detailKey === 'spf-multiple-all') {
        spfPoints = Math.min(spfPoints, 5);
        spfFix = L('Multiple/invalid SPF records can make receivers reject mail; keep exactly one valid record.', 'একাধিক/অবৈধ SPF রেকর্ডে মেইল বাতিল হতে পারে; ঠিক একটি বৈধ রেকর্ড রাখুন।');
      }
    }
    items.push({ label: 'SPF', points: spfPoints, max: 25, fix: spfFix });
  }

  if (input.dmarcKnown !== false) {
    let dmarcPoints = 0;
    let dmarcFix: string | undefined = L('Add a DMARC record at _dmarc (v=DMARC1; p=none; then tighten).', '_dmarc-এ DMARC রেকর্ড যোগ করুন (v=DMARC1; p=none; তারপর কঠোর করুন)।');
    if (input.dmarcRecord) {
      const parsed = parseDmarc(input.dmarcRecord.split(' | '));
      const policy = parsed.detailKey === 'dmarc-pass' || parsed.detailKey === 'dmarc-none'
        ? input.dmarcRecord.match(/(?:^|;)\s*p=([a-z]+)/i)?.[1]?.toLowerCase()
        : undefined;
      if (policy === 'reject') { dmarcPoints = 25; dmarcFix = undefined; }
      else if (policy === 'quarantine') { dmarcPoints = 20; dmarcFix = L('DMARC p=quarantine is good; p=reject is strongest.', 'DMARC p=quarantine ভালো; p=reject সবচেয়ে শক্তিশালী।'); }
      else if (policy === 'none') { dmarcPoints = 10; dmarcFix = L('DMARC p=none only monitors; move to quarantine/reject.', 'DMARC p=none শুধু পর্যবেক্ষণ করে; quarantine/reject-এ যান।'); }
      else { dmarcPoints = 5; dmarcFix = L('DMARC record is invalid or incomplete; keep one record with p=quarantine or p=reject.', 'DMARC রেকর্ডটি অবৈধ বা অসম্পূর্ণ; p=quarantine বা p=reject সহ একটি রেকর্ড রাখুন।'); }
    }
    items.push({ label: 'DMARC', points: dmarcPoints, max: 25, fix: dmarcFix });
  }

  if (input.dkimFound !== null) {
    items.push({
      label: L('DKIM (common selectors)', 'DKIM (সাধারণ সিলেক্টর)'),
      points: input.dkimFound ? 20 : 0,
      max: 20,
      fix: input.dkimFound ? undefined : L('Enable DKIM signing in your mail provider (a custom selector may exist that we cannot see).', 'মেইল প্রোভাইডারে DKIM সাইনিং চালু করুন (কাস্টম সিলেক্টর থাকলে তা এখানে দেখা নাও যেতে পারে)।'),
    });
  }

  if (input.ptrOk !== null && input.ptrOk !== undefined) {
    items.push({
      label: L('PTR / reverse DNS (mail host)', 'PTR / রিভার্স DNS (মেইল হোস্ট)'),
      points: input.ptrOk ? 10 : 0,
      max: 10,
      fix: input.ptrOk ? undefined : L('Ask the mail-server IP owner/host to set a PTR record.', 'মেইল সার্ভার IP-এর মালিক/হোস্টকে PTR রেকর্ড সেট করতে বলুন।'),
    });
  }

  const earned = items.reduce((a, i) => a + i.points, 0);
  const available = items.reduce((a, i) => a + i.max, 0);
  return { score: available === 0 ? 0 : Math.round((earned / available) * 100), items };
}

/* ---------- Bulk input ---------- */
export function parseBulkInput(text: string, max = 20): string[] {
  if (!Number.isFinite(max) || max <= 0) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of String(text || '').split(/[\n,;\s]+/)) {
    const item = part.trim();
    if (!item) continue;
    const key = item.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
    if (out.length >= max) break;
  }
  return out;
}

/* ---------- Search history (corrupt-storage safe) ---------- */
export interface HistoryEntry { query: string; ip: string; location: string; timestamp: number }

/** Parse persisted history; any malformed shape yields only valid entries. */
export function parseSearchHistory(raw: string | null): HistoryEntry[] {
  if (!raw) return [];
  try {
    const data = JSON.parse(raw);
    if (!Array.isArray(data)) return [];
    return data
      .filter(
        (i: any) =>
          i && typeof i.query === 'string' && i.query.trim() &&
          typeof i.ip === 'string',
      )
      .map((i: any) => ({
        query: i.query.trim().slice(0, 253),
        ip: i.ip,
        location: typeof i.location === 'string' ? i.location : '',
        timestamp: typeof i.timestamp === 'number' ? i.timestamp : 0,
      }))
      .slice(0, 10);
  } catch {
    return [];
  }
}

/* ---------- CSV export ---------- */
/** Quote a CSV cell and neutralise spreadsheet formula injection. */
export function csvCell(value: unknown): string {
  let v = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(v)) v = `'${v}`;
  return `"${v.replace(/"/g, '""')}"`;
}

/* ---------- Private / local IP classification (WebRTC) ---------- */
export function isPrivateIpAddress(ip: string): boolean {
  const v = String(ip || '').trim().toLowerCase();
  if (!v) return false;
  const normalized = normalizeIpAddress(v);
  if (normalized !== v && normalized.includes('.')) return isPrivateIpAddress(normalized);
  if (v.endsWith('.local')) return true;
  if (v === '::1' || v === '::') return true;
  if (/^fe[89ab][0-9a-f]:/.test(v)) return true; // link-local fe80::/10
  if (/^f[cd][0-9a-f]{2}:/.test(v)) return true; // unique-local fc00::/7
  const m = v.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return (
    a === 10 || a === 127 || a === 0 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) // CGNAT 100.64.0.0/10
  );
}

/* ---------- Input sanitising / validation ---------- */
export function sanitizeInput(input?: string): {
  clean: string;
  isIP: boolean;
  isDomain: boolean;
} {
  if (!input) return { clean: '', isIP: false, isDomain: false };
  const trimmed = input.trim();
  // Internal whitespace is a typo, not something to silently glue together.
  if (/\s/.test(trimmed)) return { clean: trimmed.toLowerCase(), isIP: false, isDomain: false };
  let clean = trimmed.replace(/[\u0000-\u001f\u007f]/g, '');

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(clean);
  clean = clean.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  const at = clean.lastIndexOf('@');
  if (at > 0 && !clean.slice(0, at).includes('/')) {
    // user@example.com is an email address, not a host lookup. Only strip
    // userinfo when the user actually pasted a URL.
    if (!hasScheme) return { clean: clean.toLowerCase(), isIP: false, isDomain: false };
    clean = clean.slice(at + 1);
  }

  // Strip path, query, hash
  clean = clean.split('/')[0].split('?')[0].split('#')[0];

  // Bracketed IPv6, optionally with port: [2001:db8::1]:443
  const bracket = clean.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracket) clean = bracket[1];

  // Strip a valid port for domain / IPv4 (example.com:443, 8.8.8.8:53).
  if (clean.includes(':') && clean.indexOf(':') === clean.lastIndexOf(':')) {
    const [host, port] = clean.split(':');
    if (/^\d+$/.test(port)) {
      if (Number(port) > 65535) return { clean: clean.toLowerCase(), isIP: false, isDomain: false };
      clean = host;
    }
  }

  clean = clean.trim().replace(/\.+$/, '').toLowerCase();
  // Convert internationalised domains to punycode (münchen.de -> xn--...).
  if (/[^\x00-\x7f]/.test(clean) && !clean.includes(':')) {
    try {
      clean = new URL(`http://${clean}`).hostname.replace(/\.+$/, '').toLowerCase();
    } catch {
      return { clean, isIP: false, isDomain: false };
    }
  }

  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  const isIPv4 = ipv4Regex.test(clean);
  const isIPv6 = isValidIpv6(clean);
  const isIP = isIPv4 || isIPv6;

  // Real domain: labels + alphabetic/punycode TLD. Rejects 999.999.999.999,
  // bare words, underscores and other junk that used to be sent to the APIs.
  const domainRegex =
    /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]{2,}|[a-z]{2,})$/;
  const isDomain = !isIP && domainRegex.test(clean);

  return { clean, isIP, isDomain };
}

/** Strict-enough IPv6 validation (handles :: compression, rejects a:b junk). */
export function isValidIpv6(value: string): boolean {
  if (!value.includes(':')) return false;
  if ((value.match(/::/g) || []).length > 1) return false;
  const hasCompression = value.includes('::');
  const parts = value.split(':');
  // Embedded IPv4 tail, e.g. ::ffff:1.2.3.4
  const last = parts[parts.length - 1];
  let groups = parts;
  if (last.includes('.')) {
    if (!/^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(last)) return false;
    groups = [...parts.slice(0, -1), '0', '0'];
  }
  const nonEmpty = groups.filter((g) => g !== '');
  if (!nonEmpty.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return false;
  if (hasCompression) return nonEmpty.length <= 7;
  return groups.length === 8 && nonEmpty.length === 8;
}



/* ---------- User-agent parsing (order matters) ---------- */
export function parseUserAgent(uaInput: string): { browser: string; os: string } {
  const ua = String(uaInput || '');
  let browser = 'Unknown Browser';
  const versionAfter = (token: string) => ua.split(token)[1]?.split(/[\s;]/)[0] || '';
  if (ua.includes('OPR/') || ua.includes('Opera/')) browser = `Opera ${versionAfter('OPR/') || versionAfter('Opera/')}`.trim();
  else if (ua.includes('SamsungBrowser/')) browser = `Samsung Internet ${versionAfter('SamsungBrowser/')}`.trim();
  else if (ua.includes('Edg/')) browser = `Microsoft Edge ${versionAfter('Edg/')}`.trim();
  else if (ua.includes('Firefox/')) browser = `Mozilla Firefox ${versionAfter('Firefox/')}`.trim();
  else if (ua.includes('Chrome/') || ua.includes('CriOS/')) browser = `Google Chrome ${versionAfter('Chrome/') || versionAfter('CriOS/')}`.trim();
  else if (ua.includes('Safari/')) browser = `Apple Safari ${versionAfter('Version/')}`.trim();

  let os = 'Unknown OS';
  if (/iPhone|iPad|iPod/.test(ua)) {
    const match = ua.match(/OS (\d+[._]\d+(?:[._]\d+)?)/);
    os = match ? `Apple iOS ${match[1].replace(/_/g, '.')}` : 'Apple iOS';
  } else if (ua.includes('Android')) {
    const match = ua.match(/Android\s([0-9.]*)/);
    os = match?.[1] ? `Android ${match[1]}` : 'Android';
  } else if (ua.includes('Windows NT 10.0')) os = 'Windows 10/11';
  else if (ua.includes('Windows NT 6.3')) os = 'Windows 8.1';
  else if (ua.includes('Windows NT 6.1')) os = 'Windows 7';
  else if (ua.includes('Mac OS X')) {
    const match = ua.match(/Mac OS X (\d+[._]\d+[._]?\d*)/);
    os = match ? `macOS ${match[1].replace(/_/g, '.')}` : 'macOS';
  } else if (ua.includes('Linux')) os = 'Linux';
  return { browser, os };
}

/* ---------- v2.3 visual math (real data only) ---------- */
/** Clamp an email score to a 0-100 ring percentage. */
export function scoreRingPercent(score: number): number {
  if (!Number.isFinite(score)) return 0;
  return Math.min(100, Math.max(0, Math.round(score)));
}

/** Bar heights (%) for a latency sparkline from REAL samples.
 *  Empty/invalid input returns [] so the UI shows an honest empty state. */
export function sparklineBars(samples: Array<number | null | undefined>): number[] {
  const clean = samples.filter(
    (v): v is number => typeof v === 'number' && Number.isFinite(v) && v > 0,
  );
  if (!clean.length) return [];
  const max = Math.max(...clean);
  return clean.map((v) => Math.max(12, Math.round((v / max) * 100)));
}

/* ---------- RDAP IANA bootstrap resolution (fallback when rdap.org fails) ----------
   IANA bootstrap files (data.iana.org/rdap/{dns,ipv4,ipv6}.json, CORS *)
   map TLDs / IP prefixes to registry RDAP base URLs. */
function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

function expandIpv6(ip: string): number[] | null {
  let s = ip.toLowerCase().split('%')[0];
  if (s.includes('.')) {
    const last = s.lastIndexOf(':');
    const v4 = ipv4ToInt(s.slice(last + 1));
    if (v4 === null) return null;
    s = `${s.slice(0, last)}:${Math.floor(v4 / 65536).toString(16)}:${(v4 % 65536).toString(16)}`;
  }
  const [left, right] = s.split('::');
  const l = left ? left.split(':') : [];
  const r = right !== undefined && right ? right.split(':') : [];
  if (right === undefined && l.length !== 8) return null;
  const groups = [...l, ...Array(Math.max(0, 8 - l.length - r.length)).fill('0'), ...r];
  if (groups.length !== 8) return null;
  const nums = groups.map((g) => parseInt(g || '0', 16));
  return nums.some((n) => Number.isNaN(n) || n > 0xffff) ? null : nums;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split('/');
  const bits = Number(bitsRaw);
  if (!base || Number.isNaN(bits)) return false;
  if (ip.includes(':') || base.includes(':')) {
    const a = expandIpv6(ip);
    const b = expandIpv6(base);
    if (!a || !b || bits < 0 || bits > 128) return false;
    let remaining = bits;
    for (let i = 0; i < 8 && remaining > 0; i++) {
      const take = Math.min(16, remaining);
      const mask = take === 16 ? 0xffff : (0xffff << (16 - take)) & 0xffff;
      if ((a[i] & mask) !== (b[i] & mask)) return false;
      remaining -= take;
    }
    return true;
  }
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(base);
  if (a === null || b === null || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

/** Resolve registry RDAP base URL from an IANA bootstrap `services` array.
 *  Prefers https bases. Returns null when no service covers the query. */
export function rdapBootstrapBase(services: any, query: string, isIP: boolean): string | null {
  if (!Array.isArray(services)) return null;
  const q = query.trim().toLowerCase().replace(/\.$/, '');
  const tld = isIP ? '' : q.split('.').pop() || '';
  for (const svc of services) {
    if (!Array.isArray(svc) || !Array.isArray(svc[0]) || !Array.isArray(svc[1])) continue;
    const covered = isIP
      ? svc[0].some((cidr: any) => typeof cidr === 'string' && ipInCidr(q, cidr))
      : svc[0].some((t: any) => typeof t === 'string' && t.toLowerCase() === tld);
    if (!covered) continue;
    const bases = svc[1].filter((u: any) => typeof u === 'string' && u.startsWith('http'));
    const base = bases.find((u: string) => u.startsWith('https://')) || bases[0];
    if (base) return base.endsWith('/') ? base : `${base}/`;
  }
  return null;
}
