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

/** Country from one RDAP entity, every shape registries actually publish:
 *  jCard adr value array (country = index 6), adr as object
 *  ({country} / {'country-name'}), a plain entity.country field, or a
 *  nested sub-entity. Returns undefined when none is published — the
 *  caller must keep that as honest unknown, never guess. */
export function rdapEntityCountry(entity: any): string | undefined {
  if (!entity || typeof entity !== 'object') return undefined;
  const direct = asString(entity.country) || asString(entity.countryCode) ||
    asString(entity.registrantCountry);
  if (direct) return direct;
  const arr = entity?.vcardArray?.[1];
  if (Array.isArray(arr)) {
    for (const item of arr) {
      if (!Array.isArray(item) || item[0] !== 'adr') continue;
      const value = item[3];
      if (Array.isArray(value)) {
        const country = asString(value[6]);
        if (country) return country;
      } else if (value && typeof value === 'object') {
        const country = asString(value.country) || asString(value['country-name']) ||
          asString(value.countryName);
        if (country) return country;
      } else if (typeof value === 'string' && value.trim()) {
        // Free-form adr string: only trust a trailing 2-letter code token.
        const tail = value.trim().split(/[\s,;]+/).pop() || '';
        if (/^[A-Za-z]{2}$/.test(tail)) return tail.toUpperCase();
      }
      // jCard params can also carry cc: ["adr", {"cc":"BD"}, "text", [...]]
      const cc = asString(item[1]?.cc);
      if (cc) return cc;
    }
  }
  const nested = Array.isArray(entity.entities) ? entity.entities : [];
  for (const sub of nested) {
    const country = rdapEntityCountry(sub);
    if (country) return country;
  }
  return undefined;
}

function entityByRole(entities: any[], role: string): any {
  return entities.find((e: any) => hasRole(e, role));
}

function eventDate(events: any, action: string): string | undefined {
  if (!Array.isArray(events)) return undefined;
  const found = events.find((e: any) => e?.eventAction === action);
  return typeof found?.eventDate === 'string' ? found.eventDate : undefined;
}

export function parseRdapDomain(
  data: any, query: string, now: Date = new Date(), source = 'RDAP via rdap.org',
): RdapInfo {
  // A registry/proxy answering with a DIFFERENT domain's record must never
  // be presented as this domain's WHOIS. ldhName (or unicodeName) must
  // match the query when published.
  const normName = (v: unknown) => (asString(v) || '').toLowerCase().replace(/\.$/, '');
  const ldh = normName(data?.ldhName);
  if (ldh && ldh !== normName(query) && normName(data?.unicodeName) !== normName(query)) {
    throw new Error(`RDAP record is for ${ldh}, not ${query}.`);
  }
  const entities = Array.isArray(data?.entities) ? data.entities : [];
  const registrarEntity = entityByRole(entities, 'registrar');
  const registrantEntity = entityByRole(entities, 'registrant');
  const expiresAt = eventDate(data?.events, 'expiration');
  // WHOIS country was always "—" because only data.country was read and
  // domain RDAP rarely has it: the country lives in the registrant
  // entity's vcard adr. Fallback order: registrant → administrative →
  // technical → registrar. None published = honest unknown.
  const registrantCountry = rdapEntityCountry(registrantEntity) ||
    rdapEntityCountry(entityByRole(entities, 'administrative')) ||
    rdapEntityCountry(entityByRole(entities, 'technical'));
  const registrarCountry = rdapEntityCountry(registrarEntity);
  const country = registrantCountry || registrarCountry || asString(data?.country);
  return {
    kind: 'domain',
    query,
    handle: asString(data?.handle),
    name: (asString(data?.ldhName) || query).toLowerCase(),
    registrar:
      vcardValue(registrarEntity, 'fn') ||
      (asString(registrarEntity?.handle) ? `Registrar IANA ID ${asString(registrarEntity?.handle)}` : undefined),
    registrantOrg: vcardValue(registrantEntity, 'org') || vcardValue(registrantEntity, 'fn'),
    country,
    countrySource: registrantCountry ? 'registrant'
      : registrarCountry ? 'registrar'
      : country ? 'network' : 'unknown',
    registrantCountry,
    registrarCountry,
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
    source,
  };
}

export function parseRdapIp(data: any, query: string, source = 'RDAP via rdap.org'): RdapInfo {
  const entities = Array.isArray(data?.entities) ? data.entities : [];
  const registrant = entityByRole(entities, 'registrant');
  const range =
    asString(data?.startAddress) && asString(data?.endAddress)
      ? `${asString(data.startAddress)} – ${asString(data.endAddress)}`
      : undefined;
  const networkCountry = asString(data?.country);
  const registrantCountry = rdapEntityCountry(registrant) ||
    entities.map(rdapEntityCountry).find(Boolean);
  const country = networkCountry || registrantCountry;
  return {
    kind: 'ip',
    query,
    handle: asString(data?.handle),
    name: asString(data?.name),
    registrantOrg: vcardValue(registrant, 'org') || vcardValue(registrant, 'fn') || asString(registrant?.handle),
    country,
    countrySource: networkCountry ? 'network' : registrantCountry ? 'registrant' : 'unknown',
    registrantCountry,
    registeredAt: eventDate(data?.events, 'registration'),
    lastChangedAt: eventDate(data?.events, 'last changed'),
    status: asStringArray(data?.status),
    nameservers: [],
    dnssec: null,
    networkRange: range,
    source,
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

/** Recompute daysRemaining/state for a cached cert at read time — a
 *  12h-old cache entry must not keep yesterday's day count. */
export function refreshSslInfo(ssl: SslInfo, now: Date = new Date()): SslInfo {
  if (!ssl || typeof ssl.notAfter !== 'string') return ssl;
  const days = daysUntil(ssl.notAfter, now);
  return {
    ...ssl,
    daysRemaining: days ?? ssl.daysRemaining,
    state: typeof ssl.notBefore === 'string' ? sslState(ssl.notBefore, ssl.notAfter, now) : ssl.state,
  };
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
  return { flags: Number(m[1]), tag: m[2].toLowerCase(), value: m[3], raw };
}

/* ---------- TXT normalisation ----------
   DoH JSON returns TXT as quoted character-strings: `"chunk1" "chunk2"`.
   Joining the chunks is the record. Some resolvers also surface stray
   short base64 fragments as standalone TXT answers (seen in the wild:
   'Z29vZ2xl' = base64 "google") — junk that pollutes the TXT list.
   Junk rule (deliberately narrow, so legit records survive):
   a STANDALONE token of 4–8 chars, pure base64 alphabet (optional =
   padding), containing a digit or mixed case, that base64-decodes to a
   short printable ASCII word. Anything with '=', ';', ':', '.', '-',
   '_' or a space is a real record (SPF/DMARC/DKIM/verification tokens
   all carry such marks or are far longer) and is never dropped. */
export function isTxtJunkFragment(value: string): boolean {
  const token = String(value || '').trim();
  if (token.length < 4 || token.length > 8) return false;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(token)) return false;
  if (!/\d/.test(token) && !(/[a-z]/.test(token) && /[A-Z]/.test(token))) return false;
  const core = token.replace(/=+$/, '');
  if (core.length % 4 === 1) return false; // impossible base64 length
  try {
    const padded = core + '='.repeat((4 - (core.length % 4)) % 4);
    const decoded = typeof atob === 'function'
      ? atob(padded)
      : Buffer.from(padded, 'base64').toString('binary');
    return decoded.length >= 3 && /^[\x20-\x7e]+$/.test(decoded) &&
      /^[A-Za-z0-9 ._-]+$/.test(decoded);
  } catch {
    return false;
  }
}

/** Normalise one raw DoH TXT answer; null = junk fragment / empty. */
export function normalizeTxtRecord(raw: string): string | null {
  let value = String(raw || '').trim();
  // Join quoted chunks: "a" "b" -> ab (also \" escapes inside chunks).
  if (value.includes('"')) {
    const chunks = [...value.matchAll(/"((?:\\.|[^"\\])*)"/g)].map((m) =>
      m[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'),
    );
    value = chunks.length ? chunks.join('') : value.replace(/"\s+"/g, '').replace(/^"|"$/g, '');
  }
  value = value.trim();
  if (!value || isTxtJunkFragment(value)) return null;
  return value;
}

export function normalizeTxtRecords(records: string[]): string[] {
  const out: string[] = [];
  for (const raw of records || []) {
    const value = normalizeTxtRecord(raw);
    if (value && !out.includes(value)) out.push(value);
  }
  return out;
}

function cleanTxt(txt: string): string {
  return normalizeTxtRecord(txt) || '';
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
  const syntaxError = spfSyntaxError(terms.slice(1));
  if (syntaxError) {
    return {
      status: 'warn', record,
      detail: `SPF record is invalid: ${syntaxError} Receivers may return permerror.`,
      detailKey: 'spf-invalid-syntax', detailValue: syntaxError,
    };
  }
  const allTerms = terms.filter((term) => /^[+\-~?]?all$/i.test(term));
  if (allTerms.length > 1) {
    return { status: 'warn', record, detail: 'SPF contains multiple "all" mechanisms — the record is invalid.', detailKey: 'spf-multiple-all' };
  }
  // Modifiers (exp=/redirect=) may legally follow "all" (RFC 7208);
  // a mechanism after "all" is dead text receivers ignore.
  const allIndex = terms.findIndex((term) => /^[+\-~?]?all$/i.test(term));
  if (allIndex >= 0 && terms.slice(allIndex + 1).some((term) => !/^[a-z][a-z0-9_-]*=/i.test(term))) {
    return { status: 'warn', record, detail: 'SPF "all" mechanism is not the final mechanism — receivers may ignore the rest.', detailKey: 'spf-all-not-last' };
  }
  const all = allTerms[0]?.match(/^([+\-~?])?all$/i);
  if (!all) {
    // redirect= is a legal terminator: evaluation continues at the target
    // record, so no "all" is required here.
    const redirect = terms.find((term) => /^redirect=/i.test(term));
    if (redirect) {
      return {
        status: 'pass', record,
        detail: `SPF present, redirects to ${redirect.slice('redirect='.length)} (redirect=) — the target record decides the final verdict.`,
        detailKey: 'spf-pass', detailValue: redirect.toLowerCase(),
      };
    }
    return { status: 'warn', record, detail: 'SPF present but no "all" mechanism or redirect= at the end.', detailKey: 'spf-no-all' };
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
    detail: qualifier === '~'
      ? 'SPF present, ends with ~all (softfail — not strict; forged mail may still be accepted).'
      : 'SPF present, ends with -all (strict).',
    detailKey: 'spf-pass',
    detailValue: `${qualifier}all`,
  };
}

/** Basic RFC 7208 mechanism syntax: a record receivers permerror on must
 *  never read as a clean pass. Returns a human reason or null.
 *  Macros (%{...}, %%, %_, %-) in domain-specs are legal and validated. */
function spfSyntaxError(terms: string[]): string | null {
  const MACRO = /^%\{([slodipvhcrt])(\d*)(r)?([.\-+\/_=]*)\}/i;
  // Replace legal macros with a placeholder label; null = bad macro syntax.
  const expandMacros = (value: string): string | null => {
    let out = '';
    for (let i = 0; i < value.length;) {
      if (value[i] !== '%') { out += value[i++]; continue; }
      if (/^%[%_-]/.test(value.slice(i))) { out += 'x'; i += 2; continue; }
      const m = value.slice(i).match(MACRO);
      if (!m) return null;
      out += 'x';
      i += m[0].length;
    }
    return out;
  };
  const isDomainSpec = (value: string): boolean => {
    if (!value) return false;
    const hadMacro = value.includes('%');
    const expanded = expandMacros(value);
    if (expanded === null) return false;
    const d = expanded.replace(/\.$/, '');
    if (!d || d.length > 253) return false;
    // A macro-only spec (exists:%{i}) is legal; a plain single label is not
    // a usable domain for include/redirect purposes.
    if (!d.includes('.')) return hadMacro && /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/i.test(d);
    return d.split('.').every((l) => /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/i.test(l)) &&
      !/^\d+$/.test(d.split('.').pop() || '');
  };
  const cidr = (v: string, max: number) => {
    const [addr, prefix, ...rest] = v.split('/');
    if (rest.length) return false;
    if (prefix !== undefined && (!/^\d+$/.test(prefix) || Number(prefix) > max)) return false;
    return addr;
  };
  const seenModifiers = new Set<string>();
  for (const raw of terms) {
    // Modifiers carry no qualifier; unknown modifiers are ignored per RFC.
    const modifier = raw.match(/^([a-z][a-z0-9_-]*)=(.*)$/i);
    if (modifier) {
      const name = modifier[1].toLowerCase();
      if (name === 'redirect' || name === 'exp') {
        if (seenModifiers.has(name)) return `"${raw}" repeats the ${name}= modifier.`;
        seenModifiers.add(name);
        if (!isDomainSpec(modifier[2])) return `"${raw}" has no valid domain.`;
      }
      continue;
    }
    const term = raw.replace(/^[+\-~?]/, '');
    const lower = term.toLowerCase();
    if (lower === 'all') continue;
    if (lower.startsWith('ip4:')) {
      const addr = cidr(term.slice(4), 32);
      if (!addr || !/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(addr)) {
        return `"${raw}" is not a valid IPv4 mechanism.`;
      }
      continue;
    }
    if (lower.startsWith('ip6:')) {
      const addr = cidr(term.slice(4), 128);
      if (!addr || !isValidIpv6(addr.toLowerCase())) return `"${raw}" is not a valid IPv6 mechanism.`;
      continue;
    }
    const domainMech = lower.match(/^(include|exists):(.*)$/);
    if (domainMech) {
      const domain = term.slice(domainMech[1].length + 1);
      if (!isDomainSpec(domain)) return `"${raw}" has no valid domain.`;
      continue;
    }
    const hostMech = term.match(/^(a|mx|ptr)(?::([^/]*))?(?:\/(\d+))?(?:\/\/(\d+))?$/i);
    if (hostMech) {
      if (hostMech[3] !== undefined && Number(hostMech[3]) > 32) return `"${raw}" has an invalid CIDR length.`;
      if (hostMech[4] !== undefined && Number(hostMech[4]) > 128) return `"${raw}" has an invalid CIDR length.`;
      if (hostMech[2] !== undefined && !isDomainSpec(hostMech[2])) {
        return `"${raw}" has no valid domain.`;
      }
      continue;
    }
    return `"${raw}" is not a recognised SPF mechanism.`;
  }
  return null;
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
  // RFC 7489 allows whitespace around '=' (p = reject is legal).
  const policies = [...record.matchAll(/(?:^|;)\s*p\s*=\s*([^;\s]+)/gi)].map((m) => m[1].toLowerCase());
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
  const pctTags = [...record.matchAll(/(?:^|;)\s*pct\s*=\s*([^;\s]+)/gi)].map((m) => m[1]);
  if (pctTags.length > 1 || (pctTags.length === 1 && !/^\d+$/.test(pctTags[0]))) {
    return {
      status: 'warn', record,
      detail: `DMARC pct=${pctTags.join(', ')} is invalid — pct must be one integer from 0 to 100.`,
      detailKey: 'dmarc-invalid-pct', detailValue: pctTags.join(', '),
    };
  }
  if (pctTags.length === 1 && Number(pctTags[0]) > 100) {
    return {
      status: 'warn', record,
      detail: `DMARC pct=${pctTags[0]} is invalid — pct cannot exceed 100.`,
      detailKey: 'dmarc-invalid-pct', detailValue: pctTags[0],
    };
  }
  // sp= is the subdomain policy: weaker than p= leaves subdomains
  // spoofable even when the apex enforces — never a clean pass.
  const spTags = [...record.matchAll(/(?:^|;)\s*sp\s*=\s*([^;\s]+)/gi)].map((m) => m[1].toLowerCase());
  if (spTags.length > 1 || (spTags.length === 1 && !['none', 'quarantine', 'reject'].includes(spTags[0]))) {
    return {
      status: 'warn', record,
      detail: `DMARC sp=${spTags.join(', ')} is invalid — sp must be one of none, quarantine or reject.`,
      detailKey: 'dmarc-invalid-sp', detailValue: spTags.join(', '),
    };
  }
  const strength: Record<string, number> = { none: 0, quarantine: 1, reject: 2 };
  if (spTags.length === 1 && strength[spTags[0]] < strength[policy]) {
    return {
      status: 'warn', record,
      detail: `DMARC p=${policy} but sp=${spTags[0]} — subdomains get the weaker sp policy, so subdomain mail can still be spoofed.`,
      detailKey: 'dmarc-sp-weaker', detailValue: `${policy} sp=${spTags[0]}`,
    };
  }
  if (policy === 'none') {
    return {
      status: 'warn',
      record,
      detail: 'DMARC policy is p=none (monitoring only, no enforcement).',
      detailKey: 'dmarc-none',
    };
  }
  // pct=<100 means the policy only applies to that share of mail;
  // pct=0 is enforcement effectively off — never a full pass.
  const pctRaw = record.match(/(?:^|;)\s*pct\s*=\s*(\d{1,3})/i)?.[1];
  const pct = pctRaw === undefined ? 100 : Math.min(100, Number(pctRaw));
  if (pct < 100) {
    return {
      status: 'warn',
      record,
      detail: pct === 0
        ? `DMARC p=${policy} but pct=0 — the policy applies to 0% of mail, so enforcement is effectively off.`
        : `DMARC p=${policy} but pct=${pct} — the policy only applies to ${pct}% of mail. Raise pct to 100 for full enforcement.`,
      detailKey: 'dmarc-partial-pct',
      detailValue: `${policy} pct=${pct}`,
    };
  }
  return { status: 'pass', record, detail: `DMARC present with p=${policy} policy.`, detailKey: 'dmarc-pass', detailValue: policy };
}

export interface DkimRecordInfo {
  /** Production key record (t=y testing keys excluded). */
  record: string | null;
  /** A valid key exists but only in t=y testing mode. */
  testingRecord: string | null;
}

/** Strict base64 shape: padding only as a 1–2 char suffix completing a
 *  4-char quantum, core length % 4 != 1, and actually decodable. */
export function isWellFormedBase64(value: string): boolean {
  const v = String(value || '');
  if (!v || !/^[A-Za-z0-9+/]+={0,2}$/.test(v)) return false;
  const pad = v.endsWith('==') ? 2 : v.endsWith('=') ? 1 : 0;
  const core = pad ? v.slice(0, -pad) : v;
  if (core.length % 4 === 1) return false;
  if (pad && (core.length + pad) % 4 !== 0) return false;
  try {
    const padded = core + '='.repeat((4 - (core.length % 4)) % 4);
    if (typeof atob === 'function') atob(padded);
    else Buffer.from(padded, 'base64');
    return true;
  } catch {
    return false;
  }
}

export function parseDkimRecordInfo(txtRecords: string[]): DkimRecordInfo {
  let testingRecord: string | null = null;
  for (const raw of txtRecords || []) {
    const t = cleanTxt(raw);
    const tags: Record<string, string> = {};
    for (const part of t.split(';')) {
      const eq = part.indexOf('=');
      if (eq <= 0) continue;
      const k = part.slice(0, eq).trim().toLowerCase();
      if (k && !(k in tags)) tags[k] = part.slice(eq + 1).trim();
    }
    // v= is optional, but when present it must be DKIM1 — anything else
    // is not a DKIM key record.
    if (tags.v !== undefined && tags.v.toLowerCase() !== 'dkim1') continue;
    // FWS inside the base64 p= value is legal DKIM — strip whitespace.
    // An empty p= is a revoked key, never a pass. The value must be
    // well-formed base64: alphabet + padding only at the end, a legal
    // length (core % 4 != 1), and decodable.
    const key = (tags.p || '').replace(/\s+/g, '');
    if (!isWellFormedBase64(key) || key.replace(/=/g, '').length < 20) continue;
    const flags = (tags.t || '').toLowerCase().split(':').map((f) => f.trim());
    if (flags.includes('y')) { testingRecord ??= t; continue; }
    return { record: t, testingRecord };
  }
  return { record: null, testingRecord };
}

export function parseDkimRecord(txtRecords: string[]): string | null {
  return parseDkimRecordInfo(txtRecords).record;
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
  // Only the lookup query belongs in a share link — never re-copy unrelated
  // params (tokens etc.) or the hash the visitor happened to land with.
  url.search = '';
  url.hash = '';
  if (query.trim()) url.searchParams.set('q', query.trim());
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

const stripDot = (v: string) => v.replace(/\.$/, '');
const normNum = (v: string) => String(parseInt(v, 10));

export function normalizeAnswerSet(answers: string[]): string {
  return JSON.stringify([
    ...new Set(
      answers.map((raw) => {
        const cleaned = String(raw || '').trim().replace(/"\s+"/g, '').replace(/^"|"$/g, '').replace(/\s+/g, ' ');
        // Stray base64 TXT fragments must not split an otherwise-equal set.
        if (isTxtJunkFragment(cleaned)) return '';
        const tokens = cleaned.split(' ');
        // MX: "010 mail.example.com." === "10 mail.example.com"
        const mx = cleaned.match(/^(\d+)\s+(\S+)$/);
        if (mx) return `${normNum(mx[1])} ${stripDot(mx[2].toLowerCase())}`;
        // SOA: mname rname serial refresh retry expire minimum — hostnames
        // are case-insensitive, numbers ignore leading zeros.
        if (tokens.length >= 7 && tokens.slice(2, 7).every((t) => /^\d+$/.test(t))) {
          return [
            stripDot(tokens[0].toLowerCase()), stripDot(tokens[1].toLowerCase()),
            ...tokens.slice(2, 7).map(normNum), ...tokens.slice(7),
          ].join(' ');
        }
        // SRV: priority weight port target
        if (tokens.length === 4 && tokens.slice(0, 3).every((t) => /^\d+$/.test(t))) {
          return [...tokens.slice(0, 3).map(normNum), stripDot(tokens[3].toLowerCase())].join(' ');
        }
        // CAA: flags tag "value" — tag/value hostnames case-insensitive.
        const caa = cleaned.match(/^(\d+)\s+(\S+)\s+(.+)$/);
        if (caa && /^(issue|issuewild|iodef|contactemail|contactphone)$/i.test(caa[2])) {
          return `${normNum(caa[1])} ${caa[2].toLowerCase()} ${stripDot(caa[3].replace(/^"|"$/g, '').toLowerCase())}`;
        }
        // HTTPS/SVCB: priority target SvcParams… — parameter ORDER is not
        // meaningful, so sort svcparam tokens (key lowercased, quotes off).
        if (tokens.length >= 2 && /^\d+$/.test(tokens[0]) &&
            (/^[a-z0-9_.-]+\.?$/i.test(tokens[1]) || tokens[1] === '.')) {
          const params = tokens.slice(2);
          const isSvcParam = (t: string) =>
            /^(mandatory|alpn|no-default-alpn|port|ipv4hint|ech|ipv6hint|dohpath|ohttp|tls-supported-groups|key\d+)(=.*)?$/i.test(t);
          if (params.every(isSvcParam)) {
            const normParams = params.map((t) => {
              const eq = t.indexOf('=');
              return eq < 0 ? t.toLowerCase()
                : `${t.slice(0, eq).toLowerCase()}=${t.slice(eq + 1).replace(/^"|"$/g, '')}`;
            }).sort();
            return [normNum(tokens[0]), tokens[1] === '.' ? '.' : stripDot(tokens[1].toLowerCase()), ...normParams].join(' ');
          }
          return [normNum(tokens[0]), stripDot(tokens[1].toLowerCase()), ...params].join(' ');
        }
        if (/^[0-9a-f:.]+$/i.test(cleaned) && (cleaned.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(cleaned))) {
          return normalizeIpAddress(cleaned);
        }
        // Hostnames are case-insensitive; TXT payloads are NOT. Only a
        // dotted hostname-like token is lowercased — a bare TXT token such
        // as "AbC123Token" keeps its case.
        if (/^[a-z0-9_-]+(\.[a-z0-9_-]+)+\.?$/i.test(cleaned)) {
          return stripDot(cleaned.toLowerCase());
        }
        return cleaned;
      }).filter(Boolean),
    ),
  // JSON key: a '|' join collides (['a|b'] vs ['a','b']).
  ].sort());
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
  // The empty-answer group (NXDOMAIN/NODATA at some resolvers) must never
  // "win": mid-propagation, 2 empty + 2 answering means records DO exist.
  let majorityKey = '';
  let majorityCount = 0;
  let tied = false;
  for (const [key, count] of counts) {
    if (key === '[]') continue;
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
  const hasRecords = majorityKey !== '' && majorityKey !== '[]';
  // A plurality (e.g. 2 of 4, or four different anycast answers at 1 each)
  // is not a majority and must never be presented as agreement.
  const hasMajority = hasRecords && majorityCount * 2 > responded;
  return {
    percent: responded === 0 || !hasRecords ? 0 : Math.round((majorityCount / responded) * 100),
    majority: hasMajority ? JSON.parse(majorityKey) : [],
    matches: results.map(
      (r) => hasMajority && r.answers !== null && normalizeAnswerSet(r.answers) === majorityKey,
    ),
    responded,
    tied: tied && hasRecords,
    largestCount: hasRecords ? majorityCount : 0,
    distinctCount: hasRecords ? [...counts.keys()].filter((k) => k !== '[]').length : 0,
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

/** The one resolver set both the dashboard and DNS Lab propagation use.
 *  Same names, same order, same verdict logic — the two surfaces must
 *  never contradict each other. URLs live in proService DOH_RESOLVERS;
 *  dnsLabService LAB_RESOLVERS is an alias of that same array. */
export const PROPAGATION_RESOLVER_NAMES = ['Google', 'Cloudflare', 'AliDNS', 'DNS.SB'] as const;

/** Shared propagation verdict: summary + honest headline in one call.
 *  Dashboard and Lab both render `headline` verbatim (no-majority
 *  wording included) instead of inventing their own percentage text. */
export function propagationVerdict(
  results: PropagationResult[],
  lang: 'en' | 'bn' = 'en',
): { summary: PropagationSummary; headline: string } {
  const summary = propagationSummary(results);
  return { summary, headline: propagationHeadline(summary, lang) };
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
  /** 'warn' = softened item (e.g. DKIM missing but SPF+DMARC pass). */
  status?: 'pass' | 'warn' | 'fail' | 'unknown';
}

export function emailScore(input: {
  mxCount: number;
  /** false = MX lookup failed; MX is then excluded, never scored 0. */
  mxKnown?: boolean;
  /** RFC 7505 null MX ("0 ."): domain accepts no mail by design. MX,
   *  DKIM and PTR are then not applicable — never MX 20/20. */
  nullMx?: boolean;
  spfRecord?: string;
  spfKnown?: boolean;
  dmarcRecord?: string;
  dmarcKnown?: boolean;
  dkimFound: boolean | null;
  ptrOk?: boolean | null;
  lang?: 'en' | 'bn';
}): {
  /** null when too few checks are known to judge (never a fake 100/100). */
  score: number | null;
  items: EmailScoreItem[];
  earned: number;
  available: number;
  knownCount: number;
  totalCount: number;
  partial: boolean;
  /** Honest headline; missing DKIM is a warning, not a failure, when
   *  SPF + DMARC both pass. */
  headline: string;
  dkimSoftened: boolean;
} {
  const bn = input.lang === 'bn';
  const L = (en: string, bnText: string) => (bn ? bnText : en);
  const items: EmailScoreItem[] = [];

  if (input.nullMx) {
    items.push({
      label: L('MX records (null MX — accepts no mail)', 'MX রেকর্ড (নাল MX — মেইল গ্রহণ করে না)'),
      points: 0,
      max: 0,
      fix: L('Null MX published: this domain deliberately accepts no mail, so MX/DKIM/PTR do not apply. SPF + DMARC below still protect against spoofing.', 'নাল MX প্রকাশিত: এই ডোমেইন ইচ্ছাকৃতভাবে মেইল গ্রহণ করে না, তাই MX/DKIM/PTR প্রযোজ্য নয়। নিচের SPF + DMARC তবু জালিয়াতি থেকে রক্ষা করে।'),
    });
  } else if (input.mxKnown !== false) {
    items.push({
      label: L('MX records', 'MX রেকর্ড'),
      points: input.mxCount > 0 ? 20 : 0,
      max: 20,
      fix: input.mxCount > 0 ? undefined : L('Add MX records so the domain can receive mail.', 'ডোমেইন যাতে মেইল পেতে পারে, MX রেকর্ড যোগ করুন।'),
    });
  }

  let spfPointsTotal: number | null = null;
  let dmarcPointsTotal: number | null = null;
  if (input.spfKnown !== false) {
    let spfPoints = 0;
    let spfFix: string | undefined = L('Add an SPF TXT record (v=spf1 ... -all).', 'SPF TXT রেকর্ড যোগ করুন (v=spf1 ... -all)।');
    if (input.spfRecord) {
      const parsed = parseSpf(input.spfRecord.split(' | '));
      // Never invent a qualifier: no "all" term means no +all verdict —
      // redirect= is a legal terminator, anything else is incomplete.
      const allMatch = input.spfRecord.match(/(?:^|\s)([+\-~?])?all(?:\s|$)/i);
      const qualifier = allMatch ? (allMatch[1] || '+') : null;
      const hasRedirect = /(?:^|\s)redirect=/i.test(input.spfRecord);
      if (parsed.status === 'pass' && qualifier === '-') { spfPoints = 25; spfFix = undefined; }
      else if (parsed.status === 'pass' && qualifier === '~') { spfPoints = 18; spfFix = L('SPF uses ~all (softfail); move to -all when senders are confirmed.', 'SPF-এ ~all (সফটফেইল) আছে; প্রেরক নিশ্চিত হলে -all করুন।'); }
      else if (parsed.status === 'pass' && qualifier === null && hasRedirect) { spfPoints = 18; spfFix = L('SPF redirects to another record; its strictness depends on that target — verify it ends in -all.', 'SPF অন্য রেকর্ডে রিডাইরেক্ট করে; কঠোরতা সেই টার্গেটের উপর নির্ভর করে — সেটি -all দিয়ে শেষ কিনা যাচাই করুন।'); }
      else if (qualifier === '?') { spfPoints = 10; spfFix = L('SPF uses ?all (neutral); use -all or ~all.', 'SPF-এ ?all (নিরপেক্ষ) আছে; -all বা ~all ব্যবহার করুন।'); }
      else if (qualifier === '+') { spfPoints = 5; spfFix = L('SPF +all lets anyone send as you — remove it.', 'SPF +all থাকলে যে কেউ আপনার নামে মেইল পাঠাতে পারে — সরিয়ে ফেলুন।'); }
      else { spfPoints = 5; spfFix = L('SPF record is invalid or incomplete; keep one record ending in -all.', 'SPF রেকর্ডটি অবৈধ বা অসম্পূর্ণ; -all দিয়ে শেষ হওয়া একটি রেকর্ড রাখুন।'); }
      if (parsed.detailKey === 'spf-duplicate' || parsed.detailKey === 'spf-multiple-all') {
        spfPoints = Math.min(spfPoints, 5);
        spfFix = L('Multiple/invalid SPF records can make receivers reject mail; keep exactly one valid record.', 'একাধিক/অবৈধ SPF রেকর্ডে মেইল বাতিল হতে পারে; ঠিক একটি বৈধ রেকর্ড রাখুন।');
      }
    }
    spfPointsTotal = spfPoints;
    items.push({ label: 'SPF', points: spfPoints, max: 25, fix: spfFix });
  }

  if (input.dmarcKnown !== false) {
    let dmarcPoints = 0;
    let dmarcFix: string | undefined = L('Add a DMARC record at _dmarc (v=DMARC1; p=none; then tighten).', '_dmarc-এ DMARC রেকর্ড যোগ করুন (v=DMARC1; p=none; তারপর কঠোর করুন)।');
    if (input.dmarcRecord) {
      const parsed = parseDmarc(input.dmarcRecord.split(' | '));
      const policy = ['dmarc-pass', 'dmarc-none', 'dmarc-partial-pct', 'dmarc-sp-weaker'].includes(parsed.detailKey || '')
        ? input.dmarcRecord.match(/(?:^|;)\s*p\s*=\s*([a-z]+)/i)?.[1]?.toLowerCase()
        : undefined;
      const pctRaw = input.dmarcRecord.match(/(?:^|;)\s*pct\s*=\s*(\d{1,3})/i)?.[1];
      const pct = pctRaw === undefined ? 100 : Math.min(100, Number(pctRaw));
      if (policy === 'reject') { dmarcPoints = Math.round(25 * pct / 100); dmarcFix = pct < 100 ? L(`DMARC p=reject only applies to ${pct}% of mail (pct=${pct}); raise pct to 100.`, `DMARC p=reject শুধু ${pct}% মেইলে প্রযোজ্য (pct=${pct}); pct 100 করুন।`) : undefined; }
      else if (policy === 'quarantine') { dmarcPoints = Math.round(20 * pct / 100); dmarcFix = pct < 100 ? L(`DMARC p=quarantine only applies to ${pct}% of mail (pct=${pct}); raise pct to 100, then p=reject.`, `DMARC p=quarantine শুধু ${pct}% মেইলে প্রযোজ্য (pct=${pct}); pct 100 করে p=reject করুন।`) : L('DMARC p=quarantine is good; p=reject is strongest.', 'DMARC p=quarantine ভালো; p=reject সবচেয়ে শক্তিশালী।'); }
      else if (policy === 'none') { dmarcPoints = 10; dmarcFix = L('DMARC p=none only monitors; move to quarantine/reject.', 'DMARC p=none শুধু পর্যবেক্ষণ করে; quarantine/reject-এ যান।'); }
      else { dmarcPoints = 5; dmarcFix = L('DMARC record is invalid or incomplete; keep one record with p=quarantine or p=reject.', 'DMARC রেকর্ডটি অবৈধ বা অসম্পূর্ণ; p=quarantine বা p=reject সহ একটি রেকর্ড রাখুন।'); }
      if (parsed.detailKey === 'dmarc-sp-weaker') {
        dmarcPoints = Math.min(dmarcPoints, 15);
        dmarcFix = L('DMARC sp= is weaker than p= — subdomains are not protected. Set sp= to match p=.', 'DMARC sp=, p=-এর চেয়ে দুর্বল — সাবডোমেইন সুরক্ষিত নয়। sp= কে p=-এর সমান করুন।');
      }
    }
    dmarcPointsTotal = dmarcPoints;
    items.push({ label: 'DMARC', points: dmarcPoints, max: 25, fix: dmarcFix });
  }

  // Missing DKIM used to zero 20 points and headline as a failure even
  // with strict SPF + enforcing DMARC. That over-penalises: many senders
  // sign with a custom selector we cannot see. When SPF passes
  // (-all/~all, >=18) AND DMARC enforces (quarantine/reject, >=20),
  // missing DKIM is a warning at half points, not a fail.
  const spfPass = spfPointsTotal !== null && spfPointsTotal >= 18;
  const dmarcPass = dmarcPointsTotal !== null && dmarcPointsTotal >= 20;
  const dkimSoftened = !input.nullMx && input.dkimFound === false && spfPass && dmarcPass;
  if (!input.nullMx && input.dkimFound !== null) {
    items.push({
      label: L('DKIM (common selectors)', 'DKIM (সাধারণ সিলেক্টর)'),
      points: input.dkimFound ? 20 : dkimSoftened ? 10 : 0,
      max: 20,
      status: input.dkimFound ? 'pass' : dkimSoftened ? 'warn' : 'fail',
      fix: input.dkimFound ? undefined
        : dkimSoftened
          ? L('No DKIM key found for common selectors — a warning, not a failure, because SPF and DMARC both pass. Enable DKIM signing (or check for a custom selector) to complete the setup.', 'সাধারণ সিলেক্টরে DKIM কী পাওয়া যায়নি — SPF ও DMARC দুটোই পাস থাকায় এটি সতর্কতা, ব্যর্থতা নয়। সেটআপ সম্পূর্ণ করতে DKIM সাইনিং চালু করুন (বা কাস্টম সিলেক্টর আছে কিনা দেখুন)।')
          : L('Enable DKIM signing in your mail provider (a custom selector may exist that we cannot see).', 'মেইল প্রোভাইডারে DKIM সাইনিং চালু করুন (কাস্টম সিলেক্টর থাকলে তা এখানে দেখা নাও যেতে পারে)।'),
    });
  }

  if (!input.nullMx && input.ptrOk !== null && input.ptrOk !== undefined) {
    items.push({
      label: L('PTR / reverse DNS (mail host)', 'PTR / রিভার্স DNS (মেইল হোস্ট)'),
      points: input.ptrOk ? 10 : 0,
      max: 10,
      fix: input.ptrOk ? undefined : L('Ask the mail-server IP owner/host to set a PTR record.', 'মেইল সার্ভার IP-এর মালিক/হোস্টকে PTR রেকর্ড সেট করতে বলুন।'),
    });
  }

  const earned = items.reduce((a, i) => a + i.points, 0);
  const available = items.reduce((a, i) => a + i.max, 0);
  // Rescaling a tiny known subset to /100 invents confidence: with less
  // than half the weight known the honest score is "not enough data".
  const score = available < 50 ? null : Math.round((earned / available) * 100);
  const headline = score === null
    ? L('Not enough checks could be verified to score email setup.', 'ইমেইল সেটআপ স্কোর করার মতো যথেষ্ট চেক যাচাই করা যায়নি।')
    : dkimSoftened
      ? L('SPF and DMARC pass; DKIM not found for common selectors (warning only).', 'SPF ও DMARC পাস; সাধারণ সিলেক্টরে DKIM পাওয়া যায়নি (শুধু সতর্কতা)।')
      : score >= 80
        ? L('Email authentication looks strong.', 'ইমেইল অথেনটিকেশন শক্তিশালী মনে হচ্ছে।')
        : score >= 50
          ? L('Email authentication is partly set up — see fixes below.', 'ইমেইল অথেনটিকেশন আংশিক সেটআপ করা — নিচের ফিক্সগুলো দেখুন।')
          : L('Email authentication needs work — see fixes below.', 'ইমেইল অথেনটিকেশনে কাজ দরকার — নিচের ফিক্সগুলো দেখুন।');
  return {
    score, items, earned, available,
    knownCount: items.filter((i) => i.max > 0).length, totalCount: 5, partial: available < 100,
    headline, dkimSoftened,
  };
}

/* ---------- Bulk input ---------- */
export function parseBulkInput(text: string, max = 20): string[] {
  if (!Number.isFinite(max) || max <= 0) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of String(text || '').split(/[\n,;\s]+/)) {
    const item = part.trim();
    if (!item) continue;
    // example.com / example.com. / https://example.com/x are one host —
    // dedupe (and store) the canonical form so slots are not wasted.
    const parsed = sanitizeInput(item);
    const canonical = parsed.isIP || parsed.isDomain ? parsed.clean : item;
    const key = canonical.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(canonical);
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
        ip: i.ip.trim().slice(0, 64),
        location: typeof i.location === 'string' ? i.location.slice(0, 120) : '',
        timestamp: typeof i.timestamp === 'number' && Number.isFinite(i.timestamp) && i.timestamp > 0
          ? i.timestamp : 0,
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
  // Leading whitespace does not disarm a formula in every spreadsheet.
  if (/^\s*[=+\-@\t\r]/.test(v)) v = `'${v}`;
  return `"${v.replace(/"/g, '""')}"`;
}

/* ---------- Private / local IP classification (WebRTC) ---------- */
export function isPrivateIpAddress(ip: string): boolean {
  const v = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!v) return false;
  if (v.endsWith('.local')) return true;
  // Numeric-group classification handles expanded IPv6 forms
  // (fd00:0000:… / fe80:0000:…) that prefix regexes miss.
  return ['private', 'loopback', 'link-local', 'cgnat', 'unspecified']
    .includes(classifyIpAddress(v));
}

/* ---------- Input sanitising / validation ---------- */
export function sanitizeInput(input?: string): {
  clean: string;
  isIP: boolean;
  isDomain: boolean;
  /** Human display form (IDN decoded); `clean` stays canonical punycode. */
  display: string;
} {
  if (!input) return { clean: '', isIP: false, isDomain: false, display: '' };
  const trimmed = input.trim();
  // Internal whitespace is a typo, not something to silently glue together.
  if (/\s/.test(trimmed)) return { clean: trimmed.toLowerCase(), isIP: false, isDomain: false, display: trimmed };
  let clean = trimmed.replace(/[\u0000-\u001f\u007f]/g, '');

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(clean);
  clean = clean.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  const at = clean.lastIndexOf('@');
  if (at > 0 && !clean.slice(0, at).includes('/')) {
    // user@example.com is an email address, not a host lookup. Only strip
    // userinfo when the user actually pasted a URL.
    if (!hasScheme) return { clean: clean.toLowerCase(), isIP: false, isDomain: false, display: clean };
    clean = clean.slice(at + 1);
  }

  // Strip path, query, hash
  clean = clean.split('/')[0].split('?')[0].split('#')[0];

  // Bracketed IPv6, optionally with port: [2001:db8::1]:443
  const bracket = clean.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (bracket) {
    if (bracket[2] !== undefined && (Number(bracket[2]) < 1 || Number(bracket[2]) > 65535)) {
      return { clean: clean.toLowerCase(), isIP: false, isDomain: false, display: clean };
    }
    clean = bracket[1];
  }

  // Strip a valid port for domain / IPv4 (example.com:443, 8.8.8.8:53).
  if (clean.includes(':') && clean.indexOf(':') === clean.lastIndexOf(':')) {
    const [host, port] = clean.split(':');
    if (/^\d+$/.test(port)) {
      if (Number(port) < 1 || Number(port) > 65535) return { clean: clean.toLowerCase(), isIP: false, isDomain: false, display: clean };
      clean = host;
    }
  }

  clean = clean.trim().replace(/\.+$/, '').toLowerCase();
  // Convert internationalised domains to punycode (münchen.de -> xn--...).
  if (/[^\x00-\x7f]/.test(clean) && !clean.includes(':')) {
    try {
      clean = new URL(`http://${clean}`).hostname.replace(/\.+$/, '').toLowerCase();
    } catch {
      return { clean, isIP: false, isDomain: false, display: clean };
    }
  }

  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/;
  // 010.0.0.1 is octal-ambiguous (URL parsers read 8.0.0.1) — a different
  // host than typed, so reject instead of silently looking up either one.
  const octalLike = /^\d+\.\d+\.\d+\.\d+$/.test(clean) &&
    clean.split('.').some((o) => o.length > 1 && o.startsWith('0'));
  const isIPv4 = !octalLike && ipv4Regex.test(clean);
  const isIPv6 = isValidIpv6(clean);
  const isIP = isIPv4 || isIPv6;

  // Real domain: labels + alphabetic/punycode TLD. Rejects 999.999.999.999,
  // bare words, underscores and other junk that used to be sent to the APIs.
  const domainRegex =
    /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]{2,}|[a-z]{2,})$/;
  // Fake punycode (xn--zz) decodes to nothing valid — reject up front
  // instead of sending a guaranteed-NXDOMAIN to the APIs.
  const punycodeOk = clean.split('.').every(
    (label) => !label.startsWith('xn--') || isValidPunycodeLabel(label),
  );
  const isDomain = !isIP && !octalLike && punycodeOk && domainRegex.test(clean);

  return { clean, isIP, isDomain, display: isDomain ? toUnicodeDomain(clean) : clean };
}

/** Strict IPv6 validation: rejects :::, 1:::, 1::2:, single-colon edges,
 *  octal-ambiguous embedded IPv4; accepts uppercase. */
export function isValidIpv6(value: string): boolean {
  const v = String(value || '').trim().toLowerCase();
  if (!v.includes(':') || v.includes(':::') || v.includes('%')) return false;
  const halves = v.split('::');
  if (halves.length > 2) return false;
  const hasCompression = halves.length === 2;

  const parseSide = (side: string, allowV4Tail: boolean): number | null => {
    if (side === '') return 0;
    const groups = side.split(':');
    let count = 0;
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i];
      if (g === '') return null; // single-colon edge / empty group
      if (g.includes('.')) {
        if (!allowV4Tail || i !== groups.length - 1) return null;
        const octets = g.split('.');
        const ok = octets.length === 4 && octets.every(
          (o) => /^(0|[1-9]\d{0,2})$/.test(o) && Number(o) <= 255,
        );
        if (!ok) return null;
        count += 2;
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
        count += 1;
      }
    }
    return count;
  };

  if (!hasCompression) return parseSide(v, true) === 8;
  const left = parseSide(halves[0], false);
  const right = parseSide(halves[1], true);
  if (left === null || right === null) return false;
  // '::' must stand for at least one group of zeros.
  return left + right <= 7;
}

/** RFC 3492 punycode decode check for one xn-- label. Valid only when it
 *  decodes to a string containing non-ASCII (an all-ASCII decode is not a
 *  legitimate IDN label) with no control/surrogate code points. */
export function isValidPunycodeLabel(label: string): boolean {
  const body = String(label || '').toLowerCase();
  if (!body.startsWith('xn--')) return false;
  const encoded = body.slice(4);
  if (!/^[a-z0-9-]+$/.test(encoded) || encoded.startsWith('-') || encoded.endsWith('-')) return false;
  try {
    const decoded = punycodeDecode(encoded);
    if (!decoded || decoded.length > 63) return false;
    let hasNonAscii = false;
    for (const ch of decoded) {
      const cp = ch.codePointAt(0)!;
      if (cp < 0x20 || cp === 0x7f || (cp >= 0xd800 && cp <= 0xdfff)) return false;
      if (cp > 0x7f) hasNonAscii = true;
    }
    return hasNonAscii;
  } catch {
    return false;
  }
}

function punycodeDecode(input: string): string {
  const base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
  const initialBias = 72, initialN = 128;
  const adapt = (delta: number, numPoints: number, first: boolean) => {
    delta = first ? Math.floor(delta / damp) : Math.floor(delta / 2);
    delta += Math.floor(delta / numPoints);
    let k = 0;
    while (delta > ((base - tmin) * tmax) / 2) {
      delta = Math.floor(delta / (base - tmin));
      k += base;
    }
    return k + Math.floor(((base - tmin + 1) * delta) / (delta + skew));
  };
  const digitValue = (ch: string): number => {
    const c = ch.charCodeAt(0);
    if (c >= 48 && c <= 57) return c - 48 + 26; // 0-9 -> 26-35
    if (c >= 97 && c <= 122) return c - 97;     // a-z -> 0-25
    throw new Error('bad punycode digit');
  };
  const delim = input.lastIndexOf('-');
  const output: number[] = [];
  if (delim > 0) {
    for (const ch of input.slice(0, delim)) {
      if (ch.charCodeAt(0) > 0x7f) throw new Error('non-ascii in basic part');
      output.push(ch.charCodeAt(0));
    }
  }
  let index = delim > 0 ? delim + 1 : 0;
  let n = initialN, i = 0, bias = initialBias;
  while (index < input.length) {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (index >= input.length) throw new Error('incomplete punycode');
      const digit = digitValue(input[index++]);
      i += digit * w;
      if (!Number.isSafeInteger(i)) throw new Error('punycode overflow');
      const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
      if (digit < t) break;
      w *= base - t;
      if (!Number.isSafeInteger(w)) throw new Error('punycode overflow');
    }
    const outLen = output.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    if (Math.floor(i / outLen) > 0x10ffff - n) throw new Error('code point out of range');
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i, 0, n);
    i++;
  }
  return String.fromCodePoint(...output);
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

/* ---------- Null MX (RFC 7505) ---------- */
export function isNullMx(mx: { host: string; priority?: number }[] | null | undefined): boolean {
  if (!mx || mx.length !== 1) return false;
  const only = mx[0];
  return (only.priority === 0 || only.priority === undefined) &&
    (only.host === '.' || only.host === '');
}

/* ---------- IP classification (private/reserved honesty) ---------- */
export type IpClass =
  | 'public' | 'private' | 'loopback' | 'link-local' | 'cgnat'
  | 'documentation' | 'benchmark' | 'multicast' | 'reserved' | 'unspecified';

export function classifyIpAddress(ip: string): IpClass {
  const v = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const normalized = normalizeIpAddress(v);
  const v4 = normalized.includes('.') && !normalized.includes(':') ? normalized : null;
  if (v4) {
    if (v4 === '0.0.0.0') return 'unspecified';
    const [a, b, c] = v4.split('.').map(Number);
    if (a === 127) return 'loopback';
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
    if (a === 169 && b === 254) return 'link-local';
    if (a === 100 && b >= 64 && b <= 127) return 'cgnat';
    if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) ||
        (a === 203 && b === 0 && c === 113)) return 'documentation';
    if (a === 198 && (b === 18 || b === 19)) return 'benchmark';
    if (a >= 224 && a <= 239) return 'multicast';
    if (a === 0 || a >= 240 || (a === 192 && b === 0) || (a === 192 && b === 88 && c === 99)) return 'reserved';
    return 'public';
  }
  if (v.includes(':') && isValidIpv6(v)) {
    const g = expandIpv6(v);
    if (!g) return 'reserved';
    if (g.every((n) => n === 0)) return 'unspecified';
    if (g.slice(0, 7).every((n) => n === 0) && g[7] === 1) return 'loopback';
    if ((g[0] & 0xffc0) === 0xfe80) return 'link-local';       // fe80::/10
    if ((g[0] & 0xfe00) === 0xfc00) return 'private';          // fc00::/7
    if (g[0] === 0x2001 && g[1] === 0x0db8) return 'documentation';
    if (g[0] === 0x3fff && (g[1] & 0xf000) === 0) return 'documentation'; // 3fff::/20
    if (g[0] === 0x5f00) return 'reserved'; // SRv6 SIDs 5f00::/16
    if ((g[0] & 0xff00) === 0xff00) return 'multicast';        // ff00::/8
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return 'reserved'; // 100::/64 discard
    if (g[0] === 0x0064 && g[1] === 0xff9b) return 'reserved'; // NAT64 64:ff9b::/96 + local-use /48
    if (g[0] === 0x2001 && (g[1] <= 0x0002 || g[1] === 0x0010 ||
        (g[1] & 0xfff0) === 0x0020)) return 'reserved';        // Teredo/benchmark/AMT/ORCHIDv2 specials
    if (g[0] === 0x2002) return 'public';                       // 6to4 (global)
    // Global unicast is 2000::/3; anything else unassigned/reserved.
    if ((g[0] & 0xe000) !== 0x2000) return 'reserved';
    return 'public';
  }
  return 'reserved';
}

export const isPublicIp = (ip: string): boolean => classifyIpAddress(ip) === 'public';

/** Honest label for a non-public IP, for error messages. */
export function nonPublicIpMessage(ip: string): string {
  const cls = classifyIpAddress(ip);
  const what = {
    private: 'a private (LAN) address',
    loopback: 'a loopback address (this device itself)',
    'link-local': 'a link-local address',
    cgnat: 'a carrier-grade NAT (CGNAT) address',
    documentation: 'a documentation/example address (TEST-NET)',
    benchmark: 'a benchmarking-range address',
    multicast: 'a multicast address',
    reserved: 'a reserved address',
    unspecified: 'the unspecified address',
    public: 'a public address',
  }[cls];
  return `${ip} is ${what} — it has no public geolocation or WHOIS record. This is not a network problem; try a public IP or domain.`;
}

/* ---------- Typed lookup errors (honest diagnosis) ---------- */
export type LookupErrorCode =
  | 'invalid-input' | 'nxdomain' | 'no-address-records'
  | 'resolvers-unreachable' | 'non-public-ip' | 'providers-unreachable';

export class LookupError extends Error {
  code: LookupErrorCode;
  constructor(code: LookupErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

/* ---------- Security banner wording (name only what is true) ---------- */
export function securityVerdict(security?: {
  isProxy?: boolean; isVpn?: boolean; isTor?: boolean; isHosting?: boolean;
  asnType?: string; hostingSignalSource?: string;
}): { flagged: string[]; message: string | null } {
  if (!security) return { flagged: [], message: null };
  const flagged: string[] = [];
  if (security.isProxy) flagged.push('proxy');
  if (security.isVpn) flagged.push('VPN');
  if (security.isTor) flagged.push('Tor');
  if (security.isHosting) flagged.push('hosting/datacenter');
  if (flagged.length === 0) {
    // No provider flags: still give the honest ASN-type line instead of
    // a bare UNKNOWN, and never claim "clean" from missing data.
    if (security.asnType && security.asnType !== 'unknown') {
      return {
        flagged,
        message: `Network type: ${security.asnType}. Proxy/VPN/Tor status is unknown — no provider signal was available, so this is not a clean verdict.`,
      };
    }
    return { flagged, message: null };
  }
  // Hosting alone must never be worded as "signs of proxy". A heuristic
  // hosting signal is labelled as a heuristic, not a verdict.
  const heuristic = security.hostingSignalSource === 'asn-heuristic' ||
    security.hostingSignalSource === 'known-cloud-asn';
  return {
    flagged,
    message: flagged.length === 1 && flagged[0] === 'hosting/datacenter'
      ? heuristic
        ? 'ASN/org evidence suggests a hosting/datacenter network (heuristic, normal for websites and CDNs). This is not a proxy, VPN or Tor verdict.'
        : 'This IP belongs to a hosting/datacenter network (normal for websites and CDNs). No proxy, VPN or Tor signal was detected.'
      : `Traffic shows signs of: ${flagged.join(', ')}.`,
  };
}

/* ---------- IDN display form ---------- */
export function decodePunycodeLabel(label: string): string {
  const lower = String(label || '').toLowerCase();
  if (!lower.startsWith('xn--') || !isValidPunycodeLabel(lower)) return label;
  try { return punycodeDecode(lower.slice(4)); } catch { return label; }
}

/** xn--mnchen-3ya.de -> münchen.de for display; canonical form stays punycode. */
export function toUnicodeDomain(domain: string): string {
  return String(domain || '').split('.').map(decodePunycodeLabel).join('.');
}

/* ---------- Country -> currency / calling-code fallback ----------
   Standard reference data (ISO 4217 / E.164), used only when a geo
   provider omits currency or calling code but did report the country.
   That is not a guess about the IP: the country came from the provider.
   Unknown country code -> undefined (honest N/A), never invented. */
export const COUNTRY_CURRENCY: Record<string, string> = {
  BD: 'BDT', US: 'USD', IN: 'INR', GB: 'GBP', PK: 'PKR', NP: 'NPR',
  LK: 'LKR', BT: 'BTN', MV: 'MVR', AF: 'AFN', MM: 'MMK', TH: 'THB',
  MY: 'MYR', SG: 'SGD', ID: 'IDR', PH: 'PHP', VN: 'VND', KH: 'KHR',
  LA: 'LAK', BN: 'BND', CN: 'CNY', HK: 'HKD', TW: 'TWD', JP: 'JPY',
  KR: 'KRW', MN: 'MNT', AU: 'AUD', NZ: 'NZD', CA: 'CAD', MX: 'MXN',
  BR: 'BRL', AR: 'ARS', CL: 'CLP', CO: 'COP', PE: 'PEN', VE: 'VES',
  // Eurozone
  DE: 'EUR', FR: 'EUR', IT: 'EUR', ES: 'EUR', NL: 'EUR', BE: 'EUR',
  AT: 'EUR', IE: 'EUR', PT: 'EUR', FI: 'EUR', GR: 'EUR', LU: 'EUR',
  MT: 'EUR', CY: 'EUR', EE: 'EUR', LV: 'EUR', LT: 'EUR', SK: 'EUR',
  SI: 'EUR', HR: 'EUR', AD: 'EUR', MC: 'EUR', SM: 'EUR', VA: 'EUR',
  CH: 'CHF', SE: 'SEK', NO: 'NOK', DK: 'DKK', PL: 'PLN', CZ: 'CZK',
  HU: 'HUF', RO: 'RON', BG: 'BGN', IS: 'ISK', AL: 'ALL', RS: 'RSD',
  UA: 'UAH', RU: 'RUB', BY: 'BYN', TR: 'TRY', AE: 'AED', SA: 'SAR',
  QA: 'QAR', KW: 'KWD', OM: 'OMR', BH: 'BHD', IL: 'ILS', EG: 'EGP',
  ZA: 'ZAR', NG: 'NGN', KE: 'KES', GH: 'GHS', MA: 'MAD', DZ: 'DZD',
  TN: 'TND', ET: 'ETB', TZ: 'TZS', UG: 'UGX', KZ: 'KZT', UZ: 'UZS',
  AZ: 'AZN', GE: 'GEL', AM: 'AMD', IR: 'IRR', IQ: 'IQD', JO: 'JOD',
  LB: 'LBP', YE: 'YER', FJ: 'FJD', PG: 'PGK',
};

export const COUNTRY_CALLING_CODE: Record<string, string> = {
  BD: '880', US: '1', CA: '1', IN: '91', GB: '44', PK: '92', NP: '977',
  LK: '94', BT: '975', MV: '960', AF: '93', MM: '95', TH: '66',
  MY: '60', SG: '65', ID: '62', PH: '63', VN: '84', KH: '855',
  LA: '856', BN: '673', CN: '86', HK: '852', TW: '886', JP: '81',
  KR: '82', MN: '976', AU: '61', NZ: '64', MX: '52', BR: '55',
  AR: '54', CL: '56', CO: '57', PE: '51', VE: '58', DE: '49',
  FR: '33', IT: '39', ES: '34', NL: '31', BE: '32', AT: '43',
  IE: '353', PT: '351', FI: '358', GR: '30', LU: '352', MT: '356',
  CY: '357', EE: '372', LV: '371', LT: '370', SK: '421', SI: '386',
  HR: '385', CH: '41', SE: '46', NO: '47', DK: '45', PL: '48',
  CZ: '420', HU: '36', RO: '40', BG: '359', IS: '354', AL: '355',
  RS: '381', UA: '380', RU: '7', BY: '375', TR: '90', AE: '971',
  SA: '966', QA: '974', KW: '965', OM: '968', BH: '973', IL: '972',
  EG: '20', ZA: '27', NG: '234', KE: '254', GH: '233', MA: '212',
  DZ: '213', TN: '216', ET: '251', TZ: '255', UG: '256', KZ: '7',
  UZ: '998', AZ: '994', GE: '995', AM: '374', IR: '98', IQ: '964',
  JO: '962', LB: '961', YE: '967', FJ: '679', PG: '675',
};

const normCountryCode = (code: unknown): string =>
  typeof code === 'string' ? code.trim().toUpperCase() : '';

/** ISO currency code for a country, or undefined when unmapped. */
export function currencyCodeForCountry(countryCode: unknown): string | undefined {
  return COUNTRY_CURRENCY[normCountryCode(countryCode)];
}

/** E.164 calling code (no '+', matching provider format) or undefined. */
export function callingCodeForCountry(countryCode: unknown): string | undefined {
  return COUNTRY_CALLING_CODE[normCountryCode(countryCode)];
}

/* ---------- ASN / network-type classification ----------
   Real signals for the security card when no provider gives a
   proxy/VPN/Tor verdict. Two evidence levels, always labelled:
   - known-cloud-asn: a small list of well-known cloud/CDN ASNs.
   - asn-heuristic: keywords in the ASN org / ISP name.
   This NEVER produces a proxy/VPN/Tor verdict. */
export type AsnTypeName =
  | 'hosting' | 'residential' | 'mobile' | 'business'
  | 'education' | 'government' | 'unknown';

export const KNOWN_CLOUD_ASNS: Record<number, string> = {
  13335: 'Cloudflare', 15169: 'Google', 396982: 'Google Cloud',
  16509: 'Amazon AWS', 14618: 'Amazon AWS', 8075: 'Microsoft',
  8069: 'Microsoft', 32934: 'Meta', 2906: 'Netflix',
  14061: 'DigitalOcean', 16276: 'OVH', 24940: 'Hetzner',
  63949: 'Linode (Akamai)', 20940: 'Akamai', 54113: 'Fastly',
  20473: 'Vultr', 45102: 'Alibaba Cloud', 45090: 'Tencent Cloud',
  31898: 'Oracle Cloud', 36351: 'IBM Cloud', 60068: 'CDN77',
  9009: 'M247', 51167: 'Contabo', 197540: 'netcup',
  12876: 'Scaleway', 14593: 'SpaceX Starlink',
};

const HOSTING_KEYWORDS =
  /\b(hosting|datacenter|data\s*center|cloud|colocation|colo|vps|dedicated\s*server|server\s*farm|cdn|digitalocean|linode|vultr|hetzner|ovh|contabo|leaseweb|amazon|aws|azure|google\s*cloud|alibaba\s*cloud|tencent\s*cloud|oracle\s*cloud|cloudflare|fastly|akamai|scaleway|netcup|webhost|hostinger|godaddy|namecheap|bluehost|siteground)\b/i;
const MOBILE_KEYWORDS =
  /\b(mobile|cellular|wireless|gsm|lte|5g|4g|grameenphone|banglalink|robi|teletalk|airtel|jio|vodafone|t-mobile|verizon\s*wireless|at&t\s*mobility)\b/i;
const RESIDENTIAL_KEYWORDS =
  /\b(broadband|cable|fiber|fibre|ftth|dsl|adsl|residential|home\s*internet|comcast|xfinity|spectrum|charter|cox\s*communications)\b/i;
const EDUCATION_KEYWORDS =
  /\b(university|college|school|education|academic|research\s*network|renater|geant|internet2)\b/i;
const GOVERNMENT_KEYWORDS =
  /\b(government|ministry|federal|municipal|defense|defence|army|navy|air\s*force)\b/i;
const BUSINESS_KEYWORDS =
  /\b(business|enterprise|corporate|bank|insurance|hospital|healthcare)\b/i;

export interface AsnClassification {
  asnType: AsnTypeName;
  asnTypeLabel: string;
  hostingSignal: boolean;
  hostingSignalSource: 'known-cloud-asn' | 'asn-heuristic' | 'unknown';
  signals: string[];
}

const ASN_TYPE_LABELS: Record<AsnTypeName, string> = {
  hosting: 'Hosting / datacenter network',
  residential: 'Residential ISP network',
  mobile: 'Mobile carrier network',
  business: 'Business network',
  education: 'Education / research network',
  government: 'Government network',
  unknown: 'Network type unknown',
};

export function parseAsnNumber(asn: unknown): number | null {
  const valid = (n: number) => Number.isInteger(n) && n >= 1 && n <= 4294967295 ? n : null;
  if (typeof asn === 'number') return valid(asn);
  if (typeof asn === 'string') {
    const m = asn.trim().match(/^(?:AS)?(\d+)$/i);
    if (m) return valid(Number(m[1]));
  }
  return null;
}

export function classifyAsnType(input: {
  asn?: number | string;
  org?: string;
  isp?: string;
  domain?: string;
  connectionType?: string;
}): AsnClassification {
  const signals: string[] = [];
  const asnNumber = parseAsnNumber(input.asn);
  const knownCloud = asnNumber !== null ? KNOWN_CLOUD_ASNS[asnNumber] : undefined;
  if (knownCloud) {
    signals.push(`ASN AS${asnNumber} is a known cloud/CDN network (${knownCloud}).`);
    return {
      asnType: 'hosting', asnTypeLabel: ASN_TYPE_LABELS.hosting,
      hostingSignal: true, hostingSignalSource: 'known-cloud-asn', signals,
    };
  }
  const haystack = [input.org, input.isp, input.domain, input.connectionType]
    .filter(Boolean).join(' ');
  const connectionType = (input.connectionType || '').toLowerCase();
  const pick = (asnType: AsnTypeName, why: string): AsnClassification => {
    signals.push(why);
    return {
      asnType, asnTypeLabel: ASN_TYPE_LABELS[asnType],
      hostingSignal: asnType === 'hosting',
      hostingSignalSource: 'asn-heuristic', signals,
    };
  };
  if (connectionType.includes('hosting') || connectionType.includes('datacenter')) {
    return pick('hosting', `Provider connection type "${input.connectionType}" indicates hosting (heuristic).`);
  }
  if (connectionType.includes('mobile') || connectionType.includes('cellular')) {
    return pick('mobile', `Provider connection type "${input.connectionType}" indicates a mobile network.`);
  }
  if (connectionType.includes('residential') || connectionType.includes('broadband')) {
    return pick('residential', `Provider connection type "${input.connectionType}" indicates a residential network.`);
  }
  if (connectionType.includes('business') || connectionType.includes('corporate')) {
    return pick('business', `Provider connection type "${input.connectionType}" indicates a business network.`);
  }
  if (haystack && HOSTING_KEYWORDS.test(haystack)) {
    return pick('hosting', 'ASN/org name suggests hosting/datacenter (keyword heuristic, not a proxy/VPN verdict).');
  }
  if (haystack && MOBILE_KEYWORDS.test(haystack)) {
    return pick('mobile', 'ASN/org name suggests a mobile carrier (keyword heuristic).');
  }
  if (haystack && RESIDENTIAL_KEYWORDS.test(haystack)) {
    return pick('residential', 'ASN/org name suggests a residential ISP (keyword heuristic).');
  }
  if (haystack && EDUCATION_KEYWORDS.test(haystack)) {
    return pick('education', 'ASN/org name suggests an education/research network (keyword heuristic).');
  }
  if (haystack && GOVERNMENT_KEYWORDS.test(haystack)) {
    return pick('government', 'ASN/org name suggests a government network (keyword heuristic).');
  }
  if (haystack && BUSINESS_KEYWORDS.test(haystack)) {
    return pick('business', 'ASN/org name suggests a business network (keyword heuristic).');
  }
  if (input.org || input.isp) {
    signals.push(`Network operator: ${input.isp || input.org}.`);
  }
  return {
    asnType: 'unknown', asnTypeLabel: ASN_TYPE_LABELS.unknown,
    hostingSignal: false, hostingSignalSource: 'unknown', signals,
  };
}

/** Merge provider security verdicts with ASN classification. Provider
 *  fields win; heuristics only fill hosting/asnType, never proxy/VPN/Tor. */
export function buildSecuritySignals(input: {
  provider?: { isProxy?: boolean; isVpn?: boolean; isTor?: boolean; isHosting?: boolean };
  asn?: number | string;
  org?: string;
  isp?: string;
  domain?: string;
  connectionType?: string;
}): {
  isProxy?: boolean; isVpn?: boolean; isTor?: boolean; isHosting?: boolean;
  asnType: AsnTypeName; asnTypeLabel: string;
  hostingSignal: boolean;
  hostingSignalSource: 'provider' | 'known-cloud-asn' | 'asn-heuristic' | 'unknown';
  connectionType?: string;
  signals: string[];
  securityKnown: boolean;
} {
  const classified = classifyAsnType(input);
  const provider = input.provider || {};
  const signals = [...classified.signals];
  if (provider.isProxy !== undefined || provider.isVpn !== undefined ||
      provider.isTor !== undefined || provider.isHosting !== undefined) {
    signals.push('Proxy/VPN/Tor/hosting flags reported by the geolocation provider.');
  } else {
    signals.push('No proxy/VPN/Tor provider signal — those stay unknown, not "clean".');
  }
  const isHosting = provider.isHosting !== undefined
    ? provider.isHosting
    : classified.hostingSignal ? true : undefined;
  return {
    isProxy: provider.isProxy,
    isVpn: provider.isVpn,
    isTor: provider.isTor,
    isHosting,
    asnType: classified.asnType,
    asnTypeLabel: classified.asnTypeLabel,
    hostingSignal: provider.isHosting === true || classified.hostingSignal,
    hostingSignalSource: provider.isHosting !== undefined
      ? 'provider' : classified.hostingSignalSource,
    connectionType: input.connectionType,
    signals,
    securityKnown: provider.isProxy !== undefined || provider.isVpn !== undefined ||
      provider.isTor !== undefined || provider.isHosting !== undefined ||
      classified.asnType !== 'unknown',
  };
}
