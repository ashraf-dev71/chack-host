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
  return Math.floor((t - now.getTime()) / 86_400_000);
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
  const registrarEntity = entities.find((e: any) => e?.roles?.includes('registrar'));
  const expiresAt = eventDate(data?.events, 'expiration');
  return {
    kind: 'domain',
    query,
    handle: data?.handle,
    name: (data?.ldhName || query).toLowerCase(),
    registrar:
      vcardValue(registrarEntity, 'fn') ||
      (registrarEntity?.handle ? `Registrar IANA ID ${registrarEntity.handle}` : undefined),
    registeredAt: eventDate(data?.events, 'registration'),
    expiresAt,
    lastChangedAt: eventDate(data?.events, 'last changed'),
    daysToExpiry: expiresAt ? daysUntil(expiresAt, now) : null,
    status: Array.isArray(data?.status) ? data.status : [],
    nameservers: Array.isArray(data?.nameservers)
      ? data.nameservers.map((n: any) => String(n?.ldhName || '').toLowerCase()).filter(Boolean)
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
  const registrant = entities.find((e: any) => e?.roles?.includes('registrant'));
  const range =
    data?.startAddress && data?.endAddress
      ? `${data.startAddress} – ${data.endAddress}`
      : undefined;
  return {
    kind: 'ip',
    query,
    handle: data?.handle,
    name: data?.name,
    registrantOrg: vcardValue(registrant, 'fn') || registrant?.handle,
    country: data?.country,
    registeredAt: eventDate(data?.events, 'registration'),
    lastChangedAt: eventDate(data?.events, 'last changed'),
    status: Array.isArray(data?.status) ? data.status : [],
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
  const usable = (issuances || []).filter(
    (c) =>
      c && c.not_before && c.not_after && !c.revoked &&
      !Number.isNaN(Date.parse(c.not_before)) && !Number.isNaN(Date.parse(c.not_after)) &&
      certCoversDomain(Array.isArray(c.dns_names) ? c.dns_names : [], domain),
  );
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
    issuer: best.c.issuer?.friendly_name || best.c.issuer?.name || 'Unknown issuer',
    notBefore: best.c.not_before!,
    notAfter: best.c.not_after!,
    daysRemaining: daysUntil(best.c.not_after!, now) ?? 0,
    state: best.state,
    dnsNames: Array.isArray(best.c.dns_names) ? best.c.dns_names : [],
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
  const mapped: CertSpotterIssuance[] = (entries || []).map((e) => ({
    dns_names: (e.name_value || e.common_name || '')
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean),
    issuer: { name: e.issuer_name },
    not_before: e.not_before ? `${e.not_before.replace(' ', 'T')}Z`.replace(/ZZ$/, 'Z') : undefined,
    not_after: e.not_after ? `${e.not_after.replace(' ', 'T')}Z`.replace(/ZZ$/, 'Z') : undefined,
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
    return { status: 'missing', detail: 'No SPF record (v=spf1) found in TXT records.' };
  }
  if (records.length > 1) {
    return {
      status: 'warn',
      record: records.join(' | '),
      detail: `${records.length} SPF records found — only one is allowed, receivers may reject.`,
    };
  }
  const record = records[0];
  const all = record.match(/([+\-~?])all\b/i);
  if (!all) {
    return { status: 'warn', record, detail: 'SPF present but no "all" mechanism at the end.' };
  }
  if (all[1] === '+') {
    return { status: 'warn', record, detail: 'SPF ends with +all — any server may send as this domain.' };
  }
  if (all[1] === '?') {
    return { status: 'warn', record, detail: 'SPF ends with ?all (neutral) — it does not tell receivers to reject forged mail.' };
  }
  return {
    status: 'pass',
    record,
    detail: `SPF present, ends with ${all[1]}all.`,
  };
}

export function parseDmarc(txtRecords: string[]): DnsSecurityItem {
  const records = (txtRecords || []).map(cleanTxt).filter((t) => /^v=DMARC1(\s|;|$)/i.test(t));
  if (records.length === 0) {
    return { status: 'missing', detail: 'No DMARC record found at _dmarc.' };
  }
  if (records.length > 1) {
    return {
      status: 'warn',
      record: records.join(' | '),
      detail: `${records.length} DMARC records found — only one is allowed, receivers may ignore all of them.`,
    };
  }
  const record = records[0];
  const policy = record.match(/(?:^|;)\s*p=([a-z]+)/i)?.[1]?.toLowerCase();
  if (!policy) {
    return { status: 'warn', record, detail: 'DMARC present but no p= policy tag.' };
  }
  if (policy === 'none') {
    return {
      status: 'warn',
      record,
      detail: 'DMARC policy is p=none (monitoring only, no enforcement).',
    };
  }
  return { status: 'pass', record, detail: `DMARC present with p=${policy} policy.` };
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

export function normalizeAnswerSet(answers: string[]): string {
  return [
    ...new Set(
      answers.map((a) =>
        a.trim().toLowerCase().replace(/"\s+"/g, '').replace(/^"|"$/g, '').replace(/\s+/g, ' ').replace(/\.$/, ''),
      ),
    ),
  ].sort().join('|');
}

export function propagationSummary(results: PropagationResult[]): {
  percent: number;
  majority: string[];
  matches: boolean[];
  responded: number;
} {
  const counts = new Map<string, number>();
  for (const r of results) {
    if (r.answers === null) continue;
    const key = normalizeAnswerSet(r.answers);
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  let majorityKey = '';
  let majorityCount = 0;
  for (const [key, count] of counts) {
    if (count > majorityCount) {
      majorityKey = key;
      majorityCount = count;
    }
  }
  const responded = results.filter((r) => r.answers !== null).length;
  // All-empty answers mean "record not found anywhere", not 100% propagated.
  const hasRecords = majorityKey !== '';
  return {
    percent: responded === 0 || !hasRecords ? 0 : Math.round((majorityCount / responded) * 100),
    majority: hasRecords ? majorityKey.split('|') : [],
    matches: results.map(
      (r) => hasRecords && r.answers !== null && normalizeAnswerSet(r.answers) === majorityKey,
    ),
    responded,
  };
}

/* ---------- Subdomains from CT logs ---------- */
export function extractSubdomains(names: string[], domain: string): string[] {
  const root = domain.toLowerCase().replace(/\.$/, '');
  const found = new Set<string>();
  for (const raw of names || []) {
    const name = String(raw || '').trim().toLowerCase().replace(/\.$/, '').replace(/^\*\./, '');
    if (!name || name === root) continue;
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
  dmarcRecord?: string;
  dkimFound: boolean;
  ptrOk?: boolean | null;
}): { score: number; items: EmailScoreItem[] } {
  const items: EmailScoreItem[] = [];

  items.push({
    label: 'MX records',
    points: input.mxCount > 0 ? 20 : 0,
    max: 20,
    fix: input.mxCount > 0 ? undefined : 'Add MX records so the domain can receive mail.',
  });

  let spfPoints = 0;
  let spfFix: string | undefined = 'Add an SPF TXT record (v=spf1 ... -all).';
  if (input.spfRecord) {
    if (/-all\b/i.test(input.spfRecord)) { spfPoints = 25; spfFix = undefined; }
    else if (/~all\b/i.test(input.spfRecord)) { spfPoints = 18; spfFix = 'SPF uses ~all (softfail); move to -all when senders are confirmed.'; }
    else if (/\?all\b/i.test(input.spfRecord)) { spfPoints = 10; spfFix = 'SPF uses ?all (neutral); use -all or ~all.'; }
    else if (/\+all\b/i.test(input.spfRecord)) { spfPoints = 5; spfFix = 'SPF +all lets anyone send as you — remove it.'; }
    else { spfPoints = 12; spfFix = 'SPF has no all mechanism; end it with -all.'; }
  }
  items.push({ label: 'SPF', points: spfPoints, max: 25, fix: spfFix });

  let dmarcPoints = 0;
  let dmarcFix: string | undefined = 'Add a DMARC record at _dmarc (v=DMARC1; p=none; then tighten).';
  if (input.dmarcRecord) {
    const policy = input.dmarcRecord.match(/(?:^|;)\s*p=([a-z]+)/i)?.[1]?.toLowerCase();
    if (policy === 'reject') { dmarcPoints = 25; dmarcFix = undefined; }
    else if (policy === 'quarantine') { dmarcPoints = 20; dmarcFix = 'DMARC p=quarantine is good; p=reject is strongest.'; }
    else if (policy === 'none') { dmarcPoints = 10; dmarcFix = 'DMARC p=none only monitors; move to quarantine/reject.'; }
    else { dmarcPoints = 8; dmarcFix = 'DMARC record has no p= policy.'; }
  }
  items.push({ label: 'DMARC', points: dmarcPoints, max: 25, fix: dmarcFix });

  items.push({
    label: 'DKIM (common selectors)',
    points: input.dkimFound ? 20 : 0,
    max: 20,
    fix: input.dkimFound ? undefined : 'Enable DKIM signing in your mail provider (a custom selector may exist that we cannot see).',
  });

  if (input.ptrOk !== null && input.ptrOk !== undefined) {
    items.push({
      label: 'PTR / reverse DNS',
      points: input.ptrOk ? 10 : 0,
      max: 10,
      fix: input.ptrOk ? undefined : 'Ask the IP owner/host to set a PTR record for the mail server IP.',
    });
  }

  const earned = items.reduce((a, i) => a + i.points, 0);
  const available = items.reduce((a, i) => a + i.max, 0);
  return { score: available === 0 ? 0 : Math.round((earned / available) * 100), items };
}

/* ---------- Bulk input ---------- */
export function parseBulkInput(text: string, max = 20): string[] {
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
  let clean = input.trim().replace(/[\u0000-\u0020\u007f]/g, '');

  // Strip protocol and any userinfo (user:pass@host)
  clean = clean.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  const at = clean.lastIndexOf('@');
  if (at > 0 && !clean.slice(0, at).includes('/')) clean = clean.slice(at + 1);

  // Strip path, query, hash
  clean = clean.split('/')[0].split('?')[0].split('#')[0];

  // Bracketed IPv6, optionally with port: [2001:db8::1]:443
  const bracket = clean.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracket) clean = bracket[1];

  // Strip port for domain / IPv4 (example.com:443, 8.8.8.8:53)
  if (clean.includes(':') && clean.indexOf(':') === clean.lastIndexOf(':')) {
    const [host, port] = clean.split(':');
    if (/^\d+$/.test(port)) clean = host;
  }

  clean = clean.trim().replace(/\.+$/, '').toLowerCase();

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

